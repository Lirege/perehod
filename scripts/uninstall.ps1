<#
.SYNOPSIS
    Удаление Perehod (сам запрашивает права администратора).

.DESCRIPTION
    Останавливает и удаляет службу perehod-daemon, завершает дочерние процессы
    движков из C:\ProgramData\Perehod\engines. По ключам -RemoveData / -RemoveLocalData
    удаляет данные (по умолчанию данные сохраняются).

.PARAMETER RemoveData
    Удалить %ProgramData%\Perehod (seed, движки, логи, секреты, конфиг).

.PARAMETER RemoveLocalData
    Удалить %LocalAppData%\Perehod (данные tg-ws-proxy и логи UI).

.PARAMETER Force
    Не спрашивать подтверждение при удалении данных.

.PARAMETER Pause
    В конце подождать нажатия Enter.

.PARAMETER NoElevate
    Служебный флаг (уже повышенные права).
#>
[CmdletBinding()]
param(
    [switch]$RemoveData,
    [switch]$RemoveLocalData,
    [switch]$Force,
    [switch]$Pause,
    [switch]$NoElevate
)

$ErrorActionPreference = 'Stop'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Quote-Arg([string]$value) {
    if ($value -match '[\s"]') {
        return '"' + ($value -replace '"', '\"') + '"'
    }
    return $value
}

if (-not (Test-IsAdmin) -and -not $NoElevate) {
    $scriptPath = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($scriptPath)) {
        $scriptPath = $MyInvocation.MyCommand.Path
    }
    $forward = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote-Arg $scriptPath), '-NoElevate')
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -eq 'NoElevate') { continue }
        $value = $PSBoundParameters[$key]
        if ($value -is [switch]) {
            if ($value.IsPresent) { $forward += "-$key" }
        } else {
            $forward += "-$key"
            $forward += (Quote-Arg ([string]$value))
        }
    }
    Write-Host 'Запрашиваю права администратора (подтвердите запрос UAC)…' -ForegroundColor Yellow
    $argumentLine = ($forward | ForEach-Object { $_ }) -join ' '
    try {
        $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argumentLine -Wait -PassThru
        exit $process.ExitCode
    }
    catch {
        Write-Host 'Удаление отменено: нужны права администратора.' -ForegroundColor Red
        exit 1
    }
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Ошибка: нужны права администратора.' -ForegroundColor Red
    exit 1
}

$ServiceName = 'perehod-daemon'
$DataRoot = Join-Path $env:ProgramData 'Perehod'
$LocalRoot = Join-Path $env:LOCALAPPDATA 'Perehod'

try {
    Write-Host '==> Остановка службы'
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch { }
        }
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Milliseconds 500
        Write-Host "Служба $ServiceName удалена."
    } else {
        Write-Host "Служба $ServiceName не установлена."
    }

    Write-Host '==> Завершение процессов движков из каталога Perehod'
    $engineRoot = Join-Path $DataRoot 'engines'
    if (Test-Path $engineRoot) {
        $names = @('winws2.exe', 'winws.exe', 'sing-box.exe', 'TgWsProxy_windows.exe', 'TgWsProxy_windows_7_64bit.exe')
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and ($_.ExecutablePath -like "$engineRoot\*") -and ($names -contains $_.Name)
        } | ForEach-Object {
            Write-Host ("  завершаю {0} (pid {1})" -f $_.Name, $_.ProcessId)
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    # Закрыть запущенный UI из ProgramData (чтобы можно было удалить файлы).
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ExecutablePath -and ($_.ExecutablePath -like "$DataRoot\*")
    } | ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }

    if ($RemoveData) {
        if (-not $Force) {
            $answer = Read-Host "Удалить $DataRoot (включая секреты и движки)? [y/N]"
            if ($answer -notin @('y', 'Y', 'yes', 'да', 'д')) {
                Write-Host 'Удаление данных отменено.'
                $RemoveData = $false
            }
        }
        if ($RemoveData -and (Test-Path $DataRoot)) {
            Remove-Item -Recurse -Force -Path $DataRoot
            Write-Host "Удалено: $DataRoot"
        }
    } else {
        Write-Host "Данные сохранены в $DataRoot (для удаления: -RemoveData)."
    }

    if ($RemoveLocalData -and (Test-Path $LocalRoot)) {
        Remove-Item -Recurse -Force -Path $LocalRoot
        Write-Host "Удалено: $LocalRoot"
    }

    Write-Host ''
    Write-Host 'Готово. Проверьте при необходимости:' -ForegroundColor Green
    Write-Host '  sc query WinDivert; sc query WinDivert14; driverquery | findstr /I Divert'
    Write-Host '  netsh interface tcp show global'
}
catch {
    Write-Host "Ошибка удаления: $($_.Exception.Message)" -ForegroundColor Red
    if ($Pause) { Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null }
    exit 1
}

if ($Pause) {
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
}
exit 0
