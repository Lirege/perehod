<#
.SYNOPSIS
    Простая установка Perehod в один шаг (сам запрашивает права администратора).

.DESCRIPTION
    Что делает скрипт:
      1. Если запущен не от администратора — сам перезапускается через UAC
         (PowerShell «Запуск от имени администратора») и продолжает установку.
      2. Останавливает службу perehod-daemon (если установлена и запущена, ждёт
         остановки) и завершает процессы perehod/perehod-ui, чтобы заменить занятые файлы.
      3. Создаёт C:\ProgramData\Perehod и подкаталоги (ACL: SYSTEM + Administrators;
         обычным пользователям — только traverse корня и чтение+выполнение bin\*.exe).
      4. Копирует seed (services.json, engines.json, profiles\*.json) и единый бинарник
         perehod.exe с повтором при занятости файлов; устаревшие perehod-daemon.exe,
         perehod-ui.exe и perehod-ctl.exe из bin удаляются.
      5. Регистрирует/обновляет службу perehod-daemon (binPath: "perehod.exe" --service;
         автозапуск, восстановление).
      6. Движки: если уже установлены — пропускает; иначе берёт из локального
         оффлайн-кэша (zapret 2.0.0, sing-box 1.14.11, wintun 0.14.1), а если кэша
         нет — скачивает по pinned URL с проверкой SHA-256 (perehod.exe daemon --install-engines).
         tg-ws-proxy ставится из интернета (если недоступен — предупреждение, DPI продолжает работать).
      7. Запускает службу, прописывает автозапуск UI в трей (HKCU Run\Perehod;
         отключается -NoAutostart) и открывает UI из установленного каталога (если не указан -NoUi).

.PARAMETER BinDir
    Каталог с бинарниками (по умолчанию ищет target\release, target\debug, bin\).

.PARAMETER SeedDir
    Каталог seed (по умолчанию assets\seed).

.PARAMETER CacheRoot
    Каталог оффлайн-кэша движков (по умолчанию %LOCALAPPDATA%\Temp\opencode).

.PARAMETER NoStart
    Не запускать службу.

.PARAMETER NoUi
    Не открывать UI после установки (автозапуск при этом настраивается).

.PARAMETER NoAutostart
    Не добавлять UI в автозапуск (HKCU Run\Perehod) и удалить существующую запись.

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
    [switch]$NoAutostart,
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
            if ($value.IsPresent) { $forward += "-$key" }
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

function Copy-FileWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination,
        [int]$Attempts = 8,
        [int]$DelayMilliseconds = 500
    )
    $srcPath = [IO.Path]::GetFullPath($Source)
    $dstPath = [IO.Path]::GetFullPath($Destination)
    if ($srcPath -ieq $dstPath) { return }
    $lastError = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            Copy-Item -LiteralPath $srcPath -Destination $dstPath -Force -ErrorAction Stop
            return
        }
        catch {
            $lastError = $_
            if ($attempt -lt $Attempts) {
                Start-Sleep -Milliseconds $DelayMilliseconds
            }
        }
    }
    throw "Не удалось скопировать ${srcPath} -> ${dstPath}: $($lastError.Exception.Message)"
}

function Stop-PerehodServiceIfNeeded {
    param([Parameter(Mandatory = $true)][string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "  Служба $Name не установлена (первая установка)."
        return
    }
    $svc.Refresh()
    if ($svc.Status -eq 'Stopped') {
        Write-Host "  Служба $Name уже остановлена."
        return
    }
    Write-Host ("  Останавливаю службу {0} (состояние: {1})…" -f $Name, $svc.Status)
    try {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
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
        & sc.exe stop $Name | Out-Null
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline) {
            $svc.Refresh()
            if ($svc.Status -eq 'Stopped') { break }
            Start-Sleep -Milliseconds 250
        }
    }
    if ($svc.Status -ne 'Stopped') {
        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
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
    if ($svc.Status -ne 'Stopped') {
        throw "Не удалось остановить службу $Name (состояние: $($svc.Status)). Остановите её вручную (sc.exe stop $Name) и повторите установку."
    }
    Write-Host "  Служба $Name остановлена."
}

function Stop-PerehodUiProcesses {
    $names = @('perehod', 'perehod-ui')
    $procs = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { return }
    Write-Host ("  Завершаю запущенные perehod/perehod-ui (PID: {0})…" -f (($procs | ForEach-Object { $_.Id }) -join ', '))
    foreach ($proc in $procs) {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction Stop
        }
        catch {
            Write-Host ("  Не удалось завершить {0} (PID {1}): {2}" -f $proc.ProcessName, $proc.Id, $_.Exception.Message) -ForegroundColor Yellow
        }
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-Process -Name $names -ErrorAction SilentlyContinue).Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
    $left = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        Write-Host ("  Предупреждение: процессы perehod/perehod-ui всё ещё запущены (PID: {0})." -f (($left | ForEach-Object { $_.Id }) -join ', ')) -ForegroundColor Yellow
    }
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
            if (Test-Path (Join-Path $candidate 'perehod.exe')) { $BinDir = $candidate; break }
        }
        if ([string]::IsNullOrWhiteSpace($BinDir)) {
            throw 'Не найден perehod.exe (target\release, target\debug или bin\).'
        }
    }
    if ([string]::IsNullOrWhiteSpace($SeedDir)) {
        $SeedDir = Join-Path $RepoRoot 'assets\seed'
    }
    if ([string]::IsNullOrWhiteSpace($CacheRoot)) {
        $CacheRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode'
    }

    $perehodSrc = Join-Path $BinDir 'perehod.exe'
    if (-not (Test-Path $perehodSrc)) { throw "Не найден файл $perehodSrc" }
    foreach ($seedName in @('services.json', 'engines.json')) {
        if (-not (Test-Path (Join-Path $SeedDir $seedName))) {
            throw "Не найден seed-файл $(Join-Path $SeedDir $seedName)"
        }
    }

    Write-Host '==> Подготовка к установке/обновлению'
    Stop-PerehodServiceIfNeeded -Name $ServiceName
    Stop-PerehodUiProcesses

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
    # Обычным пользователям нужен только обход корня (traverse, без чтения содержимого:
    # config/state/логи/секреты остаются закрыты), чтобы дойти до подкаталога bin.
    # /grant (без :r) добавляет ACE и не сносит существующие права.
    & icacls.exe $DataRoot '/grant' '*S-1-5-32-545:(X)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls не смог выдать Users traverse на $DataRoot" }

    Write-Host '==> Seed-файлы'
    Copy-FileWithRetry -Source (Join-Path $SeedDir 'services.json') -Destination (Join-Path $DataRoot 'seed\services.json')
    Copy-FileWithRetry -Source (Join-Path $SeedDir 'engines.json') -Destination (Join-Path $DataRoot 'seed\engines.json')
    foreach ($extraSeed in @('latency-targets.json', 'speedtest-endpoints.json', 'dns-providers.json', 'scenarios.json')) {
        $extraSeedPath = Join-Path $SeedDir $extraSeed
        if (Test-Path -LiteralPath $extraSeedPath) {
            Copy-FileWithRetry -Source $extraSeedPath -Destination (Join-Path $DataRoot "seed\$extraSeed")
        }
    }
    $profilesSrc = Join-Path $SeedDir 'profiles'
    $profilesDst = Join-Path $DataRoot 'seed\profiles'
    if (Test-Path $profilesSrc) {
        Get-ChildItem -Path $profilesSrc -Filter '*.json' -File | ForEach-Object {
            Copy-FileWithRetry -Source $_.FullName -Destination (Join-Path $profilesDst $_.Name)
        }
    }

    Write-Host '==> Бинарник'
    Copy-FileWithRetry -Source $perehodSrc -Destination (Join-Path $InstallBin 'perehod.exe')
    $perehodExe = Join-Path $InstallBin 'perehod.exe'
    foreach ($legacyName in @('perehod-daemon.exe', 'perehod-ui.exe', 'perehod-ctl.exe')) {
        $legacyPath = Join-Path $InstallBin $legacyName
        if (Test-Path -LiteralPath $legacyPath) {
            Remove-Item -LiteralPath $legacyPath -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $legacyPath) {
                Write-Host "  Предупреждение: не удалось удалить устаревший $legacyPath" -ForegroundColor Yellow
            } else {
                Write-Host "  Удалён устаревший $legacyName"
            }
        }
    }
    Write-Host "  Установлен: $perehodExe"
    # bin содержит только exe (без секретов): выдаём Users чтение+выполнение,
    # иначе обычный пользователь (не админ) не сможет запустить perehod.exe (UI, ctl).
    # /grant (без :r) сохраняет SYSTEM/Administrators:F и не ломает существующий ACL.
    & icacls.exe $InstallBin '/grant' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls не смог выдать Users RX на $InstallBin" }
    & icacls.exe $perehodExe '/grant' '*S-1-5-32-545:RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls не смог выдать Users RX на $perehodExe" }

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
            & $perehodExe daemon --install-engines --only 'zapret,sing-box,wintun' | Out-Host
            if ($LASTEXITCODE -ne 0) {
                Write-Host '  Не удалось скачать движки (нет интернета?). DPI пока недоступен, остальное установлено.' -ForegroundColor Yellow
            }
        }
    }

    if (-not $SkipTelegram -and -not (Test-Path $tgExe)) {
        Write-Host '  Пробую установить tg-ws-proxy (Telegram-мост)…'
        & $perehodExe daemon --install-engines --only 'tg-ws-proxy' | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host '  tg-ws-proxy не установлен (нужен интернет). Позже: perehod.exe daemon --install-engines --only tg-ws-proxy' -ForegroundColor Yellow
        }
    }

    # Пользовательский список zapret: co.uk нужен для CF-прокси tg-ws-proxy
    # (иначе ТСПУ обрывает TLS к CF-доменам .co.uk). Дописываем при обновлении
    # поверх уже установленного движка, сохраняя пользовательские строки.
    $zapretListsDir = Join-Path $DataRoot 'engines\zapret\2.0.0\lists'
    if (Test-Path $zapretListsDir) {
        $userListPath = Join-Path $zapretListsDir 'list-general-user.txt'
        $userListLines = @()
        if (Test-Path $userListPath) {
            $userListLines = @(Get-Content -LiteralPath $userListPath -Encoding UTF8)
        }
        if (-not ($userListLines | Where-Object { $_.Trim() -eq 'co.uk' })) {
            $userListLines += 'co.uk'
            [IO.File]::WriteAllLines($userListPath, $userListLines, (New-Object System.Text.UTF8Encoding($false)))
            Write-Host '  zapret: в lists\list-general-user.txt добавлен co.uk (для CF-прокси Telegram).'
        }
    }

    Write-Host '==> Служба perehod-daemon'
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            try { $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch { }
        }
        # PowerShell 5.1 при передаче в native exe снимает вложенные кавычки, поэтому
        # экранируем их обратным слэшем: sc.exe получит аргумент "C:\...\perehod.exe" --service.
        & sc.exe config $ServiceName 'binPath=' ('\"' + $perehodExe + '\" --service') 'start=' 'auto' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config завершился с кодом $LASTEXITCODE" }
    } else {
        New-Service -Name $ServiceName -BinaryPathName "`"$perehodExe`" --service" -DisplayName 'Perehod' -Description 'Perehod: обход DPI (winws2) и VPN-фолбэк' -StartupType Automatic | Out-Null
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

    Write-Host '==> Автозапуск UI (трей)'
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $runCommand = "`"$perehodExe`" --tray"
    if ($NoAutostart) {
        if (Test-Path -LiteralPath $runKey) {
            $existingRun = Get-ItemProperty -LiteralPath $runKey -Name 'Perehod' -ErrorAction SilentlyContinue
            if ($null -ne $existingRun) {
                Remove-ItemProperty -LiteralPath $runKey -Name 'Perehod' -ErrorAction SilentlyContinue
            }
        }
        Write-Host '  Автозапуск UI отключён (-NoAutostart).'
    } else {
        New-Item -Path $runKey -Force | Out-Null
        New-ItemProperty -Path $runKey -Name 'Perehod' -Value $runCommand -PropertyType String -Force | Out-Null
        $storedRun = (Get-ItemProperty -Path $runKey -Name 'Perehod' -ErrorAction SilentlyContinue).Perehod
        if ($storedRun -ne $runCommand) {
            Write-Host "  Предупреждение: не удалось проверить запись автозапуска HKCU Run\Perehod (ожидалось: $runCommand)." -ForegroundColor Yellow
        } else {
            Write-Host "  Автозапуск UI в трей: $runCommand (HKCU Run\Perehod)"
        }
    }

    Write-Host ''
    Write-Host 'Готово! Perehod установлен.' -ForegroundColor Green
    Write-Host "  Данные:    $DataRoot"
    Write-Host "  Бинарник:  $perehodExe"
    Write-Host '  В UI: выберите режим «Авто» и нажмите «Подобрать и включить».'
    Write-Host '  CLI: & "' + $InstallBin + '\perehod.exe" ctl status'

    if (-not $NoUi) {
        try {
            # Запуск UI из установленного каталога (C:\ProgramData\Perehod\bin), а не из dist/сборки.
            # Через explorer.exe — в пользовательской сессии и без прав администратора.
            Write-Host "Открываю UI: $perehodExe"
            & explorer.exe $perehodExe
        }
        catch {
            Write-Host "Не удалось автоматически открыть UI: запустите вручную $perehodExe" -ForegroundColor Yellow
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
