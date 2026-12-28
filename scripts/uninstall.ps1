<#
.SYNOPSIS
    Удаление Perehod (сам запрашивает права администратора).

.DESCRIPTION
    Останавливает (с ожиданием) и удаляет службу perehod-daemon (binPath: perehod.exe --service),
    завершает процессы perehod/perehod-ui и процессы движков/службы из C:\ProgramData\Perehod,
    удаляет запись автозапуска UI HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod.
    По ключам -RemoveData / -RemoveLocalData удаляет данные (по умолчанию данные сохраняются);
    при занятых файлах удаление повторяется, при неудаче выводится предупреждение.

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

function Test-ServicePresent {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ($null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { return $true }
    if (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name") { return $true }
    return $false
}

function Remove-PathWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$Attempts = 6,
        [int]$DelayMilliseconds = 500
    )
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        }
        catch {
            if ($attempt -eq $Attempts) {
                Write-Host ("  Не удалось удалить {0}: {1}" -f $Path, $_.Exception.Message) -ForegroundColor Yellow
            }
        }
        if (-not (Test-Path -LiteralPath $Path)) { return $true }
        if ($attempt -lt $Attempts) {
            Start-Sleep -Milliseconds $DelayMilliseconds
        }
    }
    return (-not (Test-Path -LiteralPath $Path))
}

$ServiceName = 'perehod-daemon'
$DataRoot = Join-Path $env:ProgramData 'Perehod'
$LocalRoot = Join-Path $env:LOCALAPPDATA 'Perehod'
$hadErrors = $false

try {
    Write-Host '==> Остановка и удаление службы'
    if (Test-ServicePresent -Name $ServiceName) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($null -ne $svc) {
            $svc.Refresh()
            if ($svc.Status -ne 'Stopped') {
                try {
                    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
                }
                catch { }
                $deadline = (Get-Date).AddSeconds(20)
                while ((Get-Date) -lt $deadline) {
                    $svc.Refresh()
                    if ($svc.Status -eq 'Stopped') { break }
                    Start-Sleep -Milliseconds 250
                }
                if ($svc.Status -ne 'Stopped') {
                    Write-Host '  Stop-Service не завершился за 20 с, пробую sc.exe stop…' -ForegroundColor Yellow
                    & sc.exe stop $ServiceName | Out-Null
                    $deadline = (Get-Date).AddSeconds(10)
                    while ((Get-Date) -lt $deadline) {
                        $svc.Refresh()
                        if ($svc.Status -eq 'Stopped') { break }
                        Start-Sleep -Milliseconds 250
                    }
                }
                if ($svc.Status -ne 'Stopped') {
                    $svcInfo = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
                    if ($null -ne $svcInfo -and $svcInfo.ProcessId -gt 0) {
                        Write-Host ("  Служба не остановилась штатно, завершаю процесс perehod (PID {0})…" -f $svcInfo.ProcessId) -ForegroundColor Yellow
                        Stop-Process -Id $svcInfo.ProcessId -Force -ErrorAction SilentlyContinue
                        $deadline = (Get-Date).AddSeconds(5)
                        while ((Get-Date) -lt $deadline) {
                            $svc.Refresh()
                            if ($svc.Status -eq 'Stopped') { break }
                            Start-Sleep -Milliseconds 250
                        }
                    }
                }
            }
            if ($svc.Status -ne 'Stopped') {
                Write-Host ("  Предупреждение: служба {0} не остановилась (состояние: {1})." -f $ServiceName, $svc.Status) -ForegroundColor Yellow
            }
        }
        & sc.exe delete $ServiceName | Out-Null
        $deleteCode = $LASTEXITCODE
        if ($deleteCode -ne 0 -and $deleteCode -ne 1060) {
            Start-Sleep -Milliseconds 500
            & sc.exe delete $ServiceName | Out-Null
            $deleteCode = $LASTEXITCODE
        }
        $deadline = (Get-Date).AddSeconds(15)
        while (((Get-Date) -lt $deadline) -and (Test-ServicePresent -Name $ServiceName)) {
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-ServicePresent -Name $ServiceName)) {
            Write-Host "Служба $ServiceName удалена."
        } else {
            if ($deleteCode -eq 1072) {
                Write-Host "Не удалось удалить службу ${ServiceName}: она помечена для удаления (код 1072). Закройте services.msc/диспетчер служб и повторите." -ForegroundColor Red
            } elseif ($deleteCode -ne 0 -and $deleteCode -ne 1060) {
                Write-Host "Не удалось удалить службу ${ServiceName} (sc.exe delete, код $deleteCode)." -ForegroundColor Red
            } else {
                Write-Host "Служба $ServiceName всё ещё присутствует после удаления. Повторите удаление или перезагрузите систему." -ForegroundColor Red
            }
            $hadErrors = $true
        }
    } else {
        Write-Host "Служба $ServiceName не установлена."
    }

    Write-Host '==> Завершение процессов Perehod'
    $processNames = @('perehod', 'perehod-ui')
    $uiProcs = @(Get-Process -Name $processNames -ErrorAction SilentlyContinue)
    if ($uiProcs.Count -gt 0) {
        Write-Host ("  Завершаю perehod/perehod-ui (PID: {0})…" -f (($uiProcs | ForEach-Object { $_.Id }) -join ', '))
        foreach ($proc in $uiProcs) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline) {
            if (@(Get-Process -Name $processNames -ErrorAction SilentlyContinue).Count -eq 0) { break }
            Start-Sleep -Milliseconds 200
        }
        $uiLeft = @(Get-Process -Name $processNames -ErrorAction SilentlyContinue)
        if ($uiLeft.Count -gt 0) {
            Write-Host ("  Предупреждение: процессы perehod/perehod-ui всё ещё запущены (PID: {0})." -f (($uiLeft | ForEach-Object { $_.Id }) -join ', ')) -ForegroundColor Yellow
        }
    }

    Write-Host '==> Завершение процессов движков из каталога Perehod'
    $engineRoot = Join-Path $DataRoot 'engines'
    if (Test-Path -LiteralPath $engineRoot) {
        $names = @('winws2.exe', 'winws.exe', 'sing-box.exe', 'TgWsProxy_windows.exe', 'TgWsProxy_windows_7_64bit.exe')
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and ($_.ExecutablePath -like "$engineRoot\*") -and ($names -contains $_.Name)
        } | ForEach-Object {
            Write-Host ("  завершаю {0} (pid {1})" -f $_.Name, $_.ProcessId)
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    # Закрыть остальные процессы, запущенные из ProgramData\Perehod (служба, ctl и т.п.),
    # чтобы освободить файлы перед удалением данных.
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ExecutablePath -and ($_.ExecutablePath -like "$DataRoot\*")
    } | ForEach-Object {
        Write-Host ("  завершаю {0} (pid {1})" -f $_.Name, $_.ProcessId)
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }

    Write-Host '==> Автозапуск UI (HKCU Run)'
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    try {
        $runValue = $null
        if (Test-Path -LiteralPath $runKey) {
            $runValue = Get-ItemProperty -LiteralPath $runKey -Name 'Perehod' -ErrorAction SilentlyContinue
        }
        if ($null -ne $runValue) {
            Remove-ItemProperty -LiteralPath $runKey -Name 'Perehod' -ErrorAction Stop
            Write-Host '  Удалена запись автозапуска HKCU Run\Perehod.'
        } else {
            Write-Host '  Запись автозапуска HKCU Run\Perehod отсутствует.'
        }
    }
    catch {
        Write-Host ("  Предупреждение: не удалось удалить запись автозапуска HKCU Run\Perehod: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }

    if ($RemoveData) {
        if (-not $Force) {
            $answer = Read-Host "Удалить $DataRoot (включая секреты и движки)? [y/N]"
            if ($answer -notin @('y', 'Y', 'yes', 'да', 'д')) {
                Write-Host 'Удаление данных отменено.'
                $RemoveData = $false
            }
        }
        if ($RemoveData) {
            if (Test-Path -LiteralPath $DataRoot) {
                Start-Sleep -Milliseconds 300
                if (Remove-PathWithRetry -Path $DataRoot) {
                    Write-Host "Удалено: $DataRoot"
                } else {
                    Write-Host "Предупреждение: не удалось полностью удалить $DataRoot (файлы заняты или нет прав)." -ForegroundColor Yellow
                    $hadErrors = $true
                }
            } else {
                Write-Host "Каталог $DataRoot уже отсутствует."
            }
        }
    } else {
        Write-Host "Данные сохранены в $DataRoot (для удаления: -RemoveData)."
    }

    if ($RemoveLocalData) {
        if (Test-Path -LiteralPath $LocalRoot) {
            if (Remove-PathWithRetry -Path $LocalRoot) {
                Write-Host "Удалено: $LocalRoot"
            } else {
                Write-Host "Предупреждение: не удалось полностью удалить $LocalRoot." -ForegroundColor Yellow
                $hadErrors = $true
            }
        } else {
            Write-Host "Каталог $LocalRoot уже отсутствует."
        }
    }

    Write-Host ''
    if ($hadErrors) {
        Write-Host 'Удаление завершено с замечаниями (см. сообщения выше).' -ForegroundColor Yellow
    } else {
        Write-Host 'Готово. Проверьте при необходимости:' -ForegroundColor Green
        Write-Host '  sc query WinDivert; sc query WinDivert14; driverquery | findstr /I Divert'
        Write-Host '  netsh interface tcp show global'
    }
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
if ($hadErrors) { exit 1 }
exit 0
