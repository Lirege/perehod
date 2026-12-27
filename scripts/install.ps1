<#
.SYNOPSIS
    Установка Perehod: каталоги с ACL, seed-файлы, бинарники, служба perehod-daemon.

.DESCRIPTION
    Запускать от имени администратора (PowerShell). Скрипт:
      * создаёт %ProgramData%\Perehod и подкаталоги (ACL: SYSTEM + Administrators);
      * копирует seed (services.json, engines.json, profiles\*.json);
      * копирует perehod-daemon.exe, perehod-ui.exe, perehod-ctl.exe из -BinDir;
      * регистрирует/обновляет службу perehod-daemon (автозапуск, восстановление);
      * по ключу -InstallEngines скачивает и проверяет движки (нужен интернет).

    Сеть не меняет; WinDivert/DPI включаются только после действий пользователя
    в UI/CLI.

.PARAMETER BinDir
    Каталог с собранными бинарниками (по умолчанию target\release, иначе target\debug).

.PARAMETER SeedDir
    Каталог seed (по умолчанию assets\seed репозитория).

.PARAMETER NoStart
    Не запускать службу после установки.

.PARAMETER InstallEngines
    После установки выполнить perehod-daemon --install-engines (нужен интернет).

.PARAMETER EngineIds
    Список движков для -InstallEngines (по умолчанию zapret,sing-box,wintun,tg-ws-proxy).
#>
[CmdletBinding()]
param(
    [string]$BinDir = '',
    [string]$SeedDir = '',
    [switch]$NoStart,
    [switch]$InstallEngines,
    [string]$EngineIds = 'zapret,sing-box,wintun,tg-ws-proxy'
)

$ErrorActionPreference = 'Stop'

$ServiceName = 'perehod-daemon'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DataRoot = Join-Path $env:ProgramData 'Perehod'
$InstallBin = Join-Path $DataRoot 'bin'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Icacls {
    param([string[]]$Arguments)
    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls завершился с кодом $LASTEXITCODE (аргументы: $($Arguments -join ' '))"
    }
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Ошибка: install.ps1 нужно запускать от имени администратора.' -ForegroundColor Red
    Write-Host 'Откройте PowerShell от имени администратора и повторите запуск.' -ForegroundColor Yellow
    exit 1
}

if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $release = Join-Path $RepoRoot 'target\release'
    $debug = Join-Path $RepoRoot 'target\debug'
    $packaged = Join-Path $RepoRoot 'bin'
    if (Test-Path (Join-Path $release 'perehod-daemon.exe')) {
        $BinDir = $release
    } elseif (Test-Path (Join-Path $debug 'perehod-daemon.exe')) {
        $BinDir = $debug
    } elseif (Test-Path (Join-Path $packaged 'perehod-daemon.exe')) {
        $BinDir = $packaged
    } else {
        throw "Не найдены собранные бинарники в target\release, target\debug или bin\. Соберите проект: cargo build --release"
    }
}
if ([string]::IsNullOrWhiteSpace($SeedDir)) {
    $SeedDir = Join-Path $RepoRoot 'assets\seed'
}

$daemonSrc = Join-Path $BinDir 'perehod-daemon.exe'
$uiSrc = Join-Path $BinDir 'perehod-ui.exe'
$ctlSrc = Join-Path $BinDir 'perehod-ctl.exe'
foreach ($file in @($daemonSrc, $uiSrc, $ctlSrc)) {
    if (-not (Test-Path $file)) {
        throw "Не найден файл $file. Соберите проект: cargo build --release"
    }
}
foreach ($seedName in @('services.json', 'engines.json')) {
    if (-not (Test-Path (Join-Path $SeedDir $seedName))) {
        throw "Не найден seed-файл $(Join-Path $SeedDir $seedName)"
    }
}

Write-Host '==> Каталоги и ACL'
foreach ($dir in @(
        $DataRoot,
        $InstallBin,
        (Join-Path $DataRoot 'seed'),
        (Join-Path $DataRoot 'seed\profiles'),
        (Join-Path $DataRoot 'engines'),
        (Join-Path $DataRoot 'logs'),
        (Join-Path $DataRoot 'reports'),
        (Join-Path $DataRoot 'secrets'),
        (Join-Path $DataRoot 'run'),
        (Join-Path $DataRoot 'data'),
        (Join-Path $DataRoot 'data\lists')
    )) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

# ACL: только SYSTEM (S-1-5-18) и Administrators (S-1-5-32-544), без наследования
# от пользователей ProgramData. SID-ы не зависят от локали Windows.
foreach ($dir in @($DataRoot, (Join-Path $DataRoot 'secrets'))) {
    Invoke-Icacls @($dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
}

Write-Host '==> Seed-файлы'
Copy-Item -Force (Join-Path $SeedDir 'services.json') (Join-Path $DataRoot 'seed\services.json')
Copy-Item -Force (Join-Path $SeedDir 'engines.json') (Join-Path $DataRoot 'seed\engines.json')
$profilesSrc = Join-Path $SeedDir 'profiles'
$profilesDst = Join-Path $DataRoot 'seed\profiles'
if (Test-Path $profilesSrc) {
    Get-ChildItem -Path $profilesSrc -Filter '*.json' -File | ForEach-Object {
        Copy-Item -Force $_.FullName (Join-Path $profilesDst $_.Name)
    }
}

Write-Host '==> Бинарники'
foreach ($file in @($daemonSrc, $uiSrc, $ctlSrc)) {
    Copy-Item -Force $file (Join-Path $InstallBin (Split-Path -Leaf $file))
}
$daemonExe = Join-Path $InstallBin 'perehod-daemon.exe'

Write-Host '==> Служба perehod-daemon'
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    & sc.exe config $ServiceName "binPath= `"$daemonExe`"" 'start=' 'auto' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config завершился с кодом $LASTEXITCODE" }
} else {
    New-Service -Name $ServiceName -BinaryPathName "`"$daemonExe`"" -DisplayName 'Perehod' -Description 'Perehod: обход DPI (winws2) и VPN-фолбэк' -StartupType Automatic | Out-Null
}
& sc.exe description $ServiceName 'Perehod: обход DPI (winws2) и VPN-фолбэк' | Out-Null
& sc.exe failure $ServiceName 'reset=' '86400' 'actions=' 'restart/5000/restart/10000/restart/30000' | Out-Null

if ($InstallEngines) {
    Write-Host "==> Установка движков ($EngineIds)"
    & $daemonExe --install-engines --only $EngineIds
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Предупреждение: установка движков не удалась (нужен интернет и доступ к GitHub).' -ForegroundColor Yellow
        Write-Host "Повторить позже: `"$daemonExe`" --install-engines --only $EngineIds" -ForegroundColor Yellow
    }
}

if (-not $NoStart) {
    Write-Host '==> Запуск службы'
    Start-Service -Name $ServiceName
    $svc = Get-Service -Name $ServiceName
    Write-Host ("Служба {0}: {1}" -f $ServiceName, $svc.Status)
} else {
    Write-Host 'Служба установлена, но не запущена (-NoStart).'
}

Write-Host ''
Write-Host 'Готово. Установлено:'
Write-Host "  данные:   $DataRoot"
Write-Host "  бинарники: $InstallBin"
Write-Host "  CLI:      `"$InstallBin\perehod-ctl.exe`" status"
Write-Host "  UI:       `"$InstallBin\perehod-ui.exe`""
Write-Host '  движки:   perehod-daemon --install-engines (если не устанавливались)'
