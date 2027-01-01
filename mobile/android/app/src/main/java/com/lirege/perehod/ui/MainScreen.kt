package com.lirege.perehod.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.lirege.perehod.AppUiState
import com.lirege.perehod.MainViewModel
import com.lirege.perehod.PerehodVpnService
import com.lirege.perehod.VpnStatus

@Composable
fun PerehodApp(
    viewModel: MainViewModel,
    state: AppUiState,
    vpnStatus: VpnStatus,
) {
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    var selectedTab by rememberSaveable { mutableStateOf(0) }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (!granted) {
            viewModel.showMessage("Уведомления запрещены: защита запустится, но статус не будет виден в шторке")
        }
        PerehodVpnService.start(context)
    }

    fun startProtectionService() {
        val needsPermission = Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        if (needsPermission) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            PerehodVpnService.start(context)
        }
    }

    val vpnConsentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startProtectionService()
        } else {
            viewModel.showMessage("Без разрешения Android VPN защиту включить нельзя")
        }
    }

    fun startProtection() {
        if (state.subscription == null) {
            viewModel.showMessage("Сначала импортируйте подписку во вкладке «Подписка»")
            selectedTab = 1
            return
        }
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            startProtectionService()
        }
    }

    val message = state.message
    LaunchedEffect(message) {
        if (message != null) {
            snackbarHostState.showSnackbar(message)
            viewModel.clearMessage()
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = "Главная") },
                    label = { Text("Главная") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Lock, contentDescription = "Подписка") },
                    label = { Text("Подписка") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.List, contentDescription = "Маршруты") },
                    label = { Text("Маршруты") },
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Настройки") },
                    label = { Text("Настройки") },
                )
            }
        },
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            when (selectedTab) {
                0 -> HomeScreen(
                    state = state,
                    vpnStatus = vpnStatus,
                    onToggle = {
                        val active = vpnStatus is VpnStatus.Running || vpnStatus is VpnStatus.Starting
                        if (active) {
                            try {
                                PerehodVpnService.stop(context)
                            } catch (e: Exception) {
                                viewModel.showMessage("Не удалось остановить защиту")
                            }
                        } else {
                            startProtection()
                        }
                    },
                    onOpenSubscription = { selectedTab = 1 },
                )

                1 -> SubscriptionScreen(
                    state = state,
                    onImport = viewModel::importSubscription,
                    onRefresh = viewModel::refreshSubscription,
                    onDelete = viewModel::deleteSubscription,
                )

                2 -> RoutesScreen(
                    state = state,
                    onToggleService = viewModel::toggleService,
                    onAddDomain = viewModel::addCustomDomain,
                    onRemoveDomain = viewModel::removeCustomDomain,
                    onSelectServer = viewModel::selectServer,
                )

                else -> SettingsScreen(
                    state = state,
                    onTheme = viewModel::setTheme,
                    onPerAppMode = viewModel::setPerAppMode,
                    onTogglePackage = viewModel::setPackageSelected,
                )
            }
        }
    }
}
