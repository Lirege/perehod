<#
.SYNOPSIS
    Удаление Perehod: остановка и удаление службы, опционально — данных.

.DESCRIPTION
    Запускать от имени администратора. Скрипт:
      * останавливает и удаляет службу perehod-daemon;
      * завершает дочерние процессы движков, запущенные из
        %ProgramData%\Perehod\engines (winws2, sing-box, tg-ws-proxy);
      * по ключу -RemoveData удаляет %ProgramData%\Perehod;
      * по ключу -RemoveLocalData удаляет %LocalAppData%\Perehod.

    Сеть (маршруты, DNS, WinDivert-службы) скрипт не меняет: чистое
    восстановление выполняет сам daemon при остановке (NetGuard). Если служба
    была убита аварийно, проверьте `sc query WinDivert` и `netsh interface tcp
    show global` вручную (см. docs/manual-smoke.md).

.PARAMETER RemoveData
    Удалить %ProgramData%\Perehod (seed, движки, логи, секреты, конфиг).

.PARAMETER RemoveLocalData
    Удалить %LocalAppData%\Perehod (данные/логи tg-ws-proxy и UI).

.PARAMETER Force
    Не спрашивать подтверждение при удалении данных.
#>
[CmdletBinding()]
param(
    [switch]$RemoveData,
    [switch]$RemoveLocalData,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'perehod-daemon'
$DataRoot = Join-Path $env:ProgramData 'Perehod'
$LocalRoot = Join-Path $env:LOCALAPPDATA 'Perehod'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Ошибка: uninstall.ps1 нужно запускать от имени администратора.' -ForegroundColor Red
    exit 1
}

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
Write-Host 'Готово. Проверьте при необходимости:'
Write-Host '  sc query WinDivert; sc query WinDivert14; driverquery | findstr /I Divert'
Write-Host '  netsh interface tcp show global'
