<#
.SYNOPSIS
    Простая установка Perehod в один шаг (сам запрашивает права администратора).

.DESCRIPTION
    Что делает скрипт:
      1. Если запущен не от администратора — сам перезапускается через UAC
         (PowerShell «Запуск от имени администратора») и продолжает установку.
      2. Создаёт C:\ProgramData\Perehod и подкаталоги (ACL: SYSTEM + Administrators).
      3. Копирует seed (services.json, engines.json, profiles\*.json) и бинарники
         (perehod-daemon.exe, perehod-ui.exe, perehod-ctl.exe).
      4. Регистрирует/обновляет службу perehod-daemon (автозапуск, восстановление).
      5. Движки: если уже установлены — пропускает; иначе берёт из локального
         оффлайн-кэша (zapret 2.0.0, sing-box 1.14.11, wintun 0.14.1), а если кэша
         нет — скачивает по pinned URL с проверкой SHA-256. tg-ws-proxy ставится
         из интернета (если недоступен — предупреждение, DPI продолжает работать).
      6. Запускает службу и открывает UI (если не указан -NoUi).

.PARAMETER BinDir
    Каталог с бинарниками (по умолчанию ищет target\release, target\debug, bin\).

.PARAMETER SeedDir
    Каталог seed (по умолчанию assets\seed).

.PARAMETER CacheRoot
    Каталог оффлайн-кэша движков (по умолчанию %LOCALAPPDATA%\Temp\opencode).

.PARAMETER NoStart
    Не запускать службу.

.PARAMETER NoUi
    Не открывать UI после установки.

.PARAMETER SkipTelegram
    Не пытаться скачивать tg-ws-proxy (например, без интернета).

.PARAMETER ForceDownload
    Всегда скачивать движки по сети (не использовать оффлайн-кэш).

.PARAMETER Pause
    В конце подождать нажатия Enter (чтобы окно не закрылось сразу).

.PARAMETER NoElevate
    Не перезапускаться через UAC (служебный флаг для уже повышенного процесса).
#>
[CmdletBinding()]
param(
    [string]$BinDir = '',
    [string]$SeedDir = '',
    [string]$CacheRoot = '',
    [switch]$NoStart,
    [switch]$NoUi,
    [switch]$SkipTelegram,
    [switch]$ForceDownload,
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
            if ($value.IsPresent) { $forward += "-$key"; if ($key -eq 'Pause') { $forward += '-NoElevate' } }
        } else {
            $forward += "-$key"
            $forward += (Quote-Arg ([string]$value))
        }
    }
    if ($forward -notcontains '-NoElevate') { $forward += '-NoElevate' }
    Write-Host 'Запрашиваю права администратора (подтвердите запрос UAC)…' -ForegroundColor Yellow
    $argumentLine = ($forward | ForEach-Object { $_ }) -join ' '
    try {
        $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argumentLine -Wait -PassThru
        exit $process.ExitCode
    }
    catch {
        Write-Host 'Установка отменена: нужны права администратора.' -ForegroundColor Red
        exit 1
    }
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Ошибка: нужны права администратора.' -ForegroundColor Red
    exit 1
}

$ServiceName = 'perehod-daemon'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DataRoot = Join-Path $env:ProgramData 'Perehod'
$InstallBin = Join-Path $DataRoot 'bin'
$ScriptsDir = $PSScriptRoot

try {
    if ([string]::IsNullOrWhiteSpace($BinDir)) {
        $candidates = @(
            (Join-Path $RepoRoot 'target\release'),
            (Join-Path $RepoRoot 'target\debug'),
            (Join-Path $RepoRoot 'bin')
        )
        foreach ($candidate in $candidates) {
            if (Test-Path (Join-Path $candidate 'perehod-daemon.exe')) { $BinDir = $candidate; break }
        }
        if ([string]::IsNullOrWhiteSpace($BinDir)) {
            throw 'Не найдены perehod-daemon.exe/perehod-ui.exe/perehod-ctl.exe (target\release, target\debug или bin\).'
        }
    }
    if ([string]::IsNullOrWhiteSpace($SeedDir)) {
        $SeedDir = Join-Path $RepoRoot 'assets\seed'
    }
    if ([string]::IsNullOrWhiteSpace($CacheRoot)) {
        $CacheRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode'
    }

    $daemonSrc = Join-Path $BinDir 'perehod-daemon.exe'
    $uiSrc = Join-Path $BinDir 'perehod-ui.exe'
    $ctlSrc = Join-Path $BinDir 'perehod-ctl.exe'
    foreach ($file in @($daemonSrc, $uiSrc, $ctlSrc)) {
        if (-not (Test-Path $file)) { throw "Не найден файл $file" }
    }
    foreach ($seedName in @('services.json', 'engines.json')) {
        if (-not (Test-Path (Join-Path $SeedDir $seedName))) {
            throw "Не найден seed-файл $(Join-Path $SeedDir $seedName)"
        }
    }

    Write-Host '==> Каталоги и права доступа'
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
    foreach ($dir in @($DataRoot, (Join-Path $DataRoot 'secrets'))) {
        & icacls.exe $dir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls не смог настроить права на $dir" }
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
    $uiExe = Join-Path $InstallBin 'perehod-ui.exe'

    Write-Host '==> Движки (DPI, VPN, Telegram)'
    $zapretExe = Join-Path $DataRoot 'engines\zapret\2.0.0\bin\winws2.exe'
    $singboxExe = Join-Path $DataRoot 'engines\sing-box\1.14.11\sing-box.exe'
    $wintunDll = Join-Path $DataRoot 'engines\sing-box\1.14.11\wintun.dll'
    $tgExe = Join-Path $DataRoot 'engines\tg-ws-proxy\1.12.0\TgWsProxy_windows.exe'
    $coreInstalled = (Test-Path $zapretExe) -and (Test-Path $singboxExe) -and (Test-Path $wintunDll)

    if ($coreInstalled -and -not $ForceDownload) {
        Write-Host '  Основные движки уже установлены.'
    } else {
        $offlineScript = Join-Path $ScriptsDir 'prepare-offline-engines.ps1'
        $cacheZapret = Join-Path $CacheRoot 'zapret-2.0.0\extracted\zapret-discord-youtube-2.0.0\bin\winws2.exe'
        $cacheSingBox = Join-Path $CacheRoot 'incy-research\sbexe\sing-box-1.14.11-windows-amd64\sing-box.exe'
        $cacheWintun = Join-Path $CacheRoot 'wintun-0.14.1\wintun\bin\amd64\wintun.dll'
        if (-not $ForceDownload -and (Test-Path $offlineScript) -and (Test-Path $cacheZapret) -and (Test-Path $cacheSingBox) -and (Test-Path $cacheWintun)) {
            Write-Host '  Использую локальный кэш движков (интернет не нужен)…'
            & $offlineScript -DataRoot $DataRoot -CacheRoot $CacheRoot | Out-Host
            if ($LASTEXITCODE -ne 0) { throw 'prepare-offline-engines.ps1 завершился с ошибкой' }
        } else {
            Write-Host '  Скачиваю движки по сети (SHA-256 проверяется)…'
            & $daemonExe --install-engines --only 'zapret,sing-box,wintun'
            if ($LASTEXITCODE -ne 0) {
                Write-Host '  Не удалось скачать движки (нет интернета?). DPI пока недоступен, остальное установлено.' -ForegroundColor Yellow
            }
        }
    }

    if (-not $SkipTelegram -and -not (Test-Path $tgExe)) {
        Write-Host '  Пробую установить tg-ws-proxy (Telegram-мост)…'
        & $daemonExe --install-engines --only 'tg-ws-proxy' | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host '  tg-ws-proxy не установлен (нужен интернет). Позже: perehod-daemon.exe --install-engines --only tg-ws-proxy' -ForegroundColor Yellow
        }
    }

    Write-Host '==> Служба perehod-daemon'
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            try { $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch { }
        }
        & sc.exe config $ServiceName "binPath= `"$daemonExe`"" 'start=' 'auto' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config завершился с кодом $LASTEXITCODE" }
    } else {
        New-Service -Name $ServiceName -BinaryPathName "`"$daemonExe`"" -DisplayName 'Perehod' -Description 'Perehod: обход DPI (winws2) и VPN-фолбэк' -StartupType Automatic | Out-Null
    }
    & sc.exe description $ServiceName 'Perehod: обход DPI (winws2) и VPN-фолбэк' | Out-Null
    & sc.exe failure $ServiceName 'reset=' '86400' 'actions=' 'restart/5000/restart/10000/restart/30000' | Out-Null

    if (-not $NoStart) {
        Write-Host '==> Запуск службы'
        Start-Service -Name $ServiceName
        $svc = Get-Service -Name $ServiceName
        Write-Host ("Служба {0}: {1}" -f $ServiceName, $svc.Status)
    } else {
        Write-Host 'Служба установлена, но не запущена (-NoStart).'
    }

    Write-Host ''
    Write-Host 'Готово! Perehod установлен.' -ForegroundColor Green
    Write-Host "  Данные:    $DataRoot"
    Write-Host "  Бинарники: $InstallBin"
    Write-Host '  В UI: выберите режим «Авто» и нажмите «Подобрать и включить».'
    Write-Host '  CLI: & "' + $InstallBin + '\perehod-ctl.exe" status'

    if (-not $NoUi) {
        try {
            # Запуск UI через оболочку пользователя (без прав администратора).
            & explorer.exe $uiExe
        }
        catch {
            Write-Host "Не удалось автоматически открыть UI: запустите вручную $uiExe" -ForegroundColor Yellow
        }
    }
}
catch {
    Write-Host "Ошибка установки: $($_.Exception.Message)" -ForegroundColor Red
    if ($Pause) { Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null }
    exit 1
}

if ($Pause) {
    Write-Host ''
    Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
}
exit 0
