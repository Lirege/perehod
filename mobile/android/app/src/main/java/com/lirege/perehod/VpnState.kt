package com.lirege.perehod

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface VpnStatus {
    data object Stopped : VpnStatus
    data object Starting : VpnStatus
    data object Running : VpnStatus
    data class Failed(val message: String) : VpnStatus
}

/** Состояние защиты в процессе приложения; UI читает через StateFlow. */
object VpnState {
    private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Stopped)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    fun set(value: VpnStatus) {
        _status.value = value
    }
}
