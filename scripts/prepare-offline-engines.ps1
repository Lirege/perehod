<#
.SYNOPSIS
    Оффлайн-установка движков Perehod из локального кэша (без интернета).

.DESCRIPTION
    Копирует уже скачанные/распакованные движки из кэша исследований:
      * zapret 2.0.0 (C:\...\Temp\opencode\zapret-2.0.0\extracted\zapret-discord-youtube-2.0.0)
      * sing-box 1.14.11 (C:\...\Temp\opencode\incy-research\sbexe\sing-box-1.14.11-windows-amd64)
      * wintun 0.14.1 (C:\...\Temp\opencode\wintun-0.14.1\wintun)
    в <DataRoot>\engines\<id>\<version>\ и выполняет post-install:
      * zapret: lists\ipset-all.txt = 203.0.113.113/32 (none), lists\protected-exclude.txt;
      * wintun.dll копируется рядом с sing-box.exe и в engines\wintun\0.14.1\wintun\bin\amd64\.
    tg-ws-proxy в кэше отсутствует — его поставить позже: perehod.exe daemon --install-engines --only tg-ws-proxy.

.PARAMETER DataRoot
    Каталог данных Perehod (по умолчанию %ProgramData%\Perehod). Для dev-запуска можно указать
    пользовательский каталог (например <dev>\Perehod).

.PARAMETER CacheRoot
    Каталог кэша (по умолчанию %LOCALAPPDATA%\Temp\opencode).
#>
[CmdletBinding()]
param(
    [string]$DataRoot = '',
    [string]$CacheRoot = ''
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($DataRoot)) {
    $DataRoot = Join-Path $env:ProgramData 'Perehod'
}
if ([string]::IsNullOrWhiteSpace($CacheRoot)) {
    $CacheRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode'
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$defaultRoot = Join-Path $env:ProgramData 'Perehod'
if (-not $isAdmin -and ($DataRoot.TrimEnd('\') -ieq $defaultRoot.TrimEnd('\'))) {
    Write-Host 'Ошибка: для установки движков в C:\ProgramData\Perehod нужны права администратора.' -ForegroundColor Red
    Write-Host 'Запустите PowerShell от имени администратора (или укажите -DataRoot <пользовательский каталог>).' -ForegroundColor Yellow
    exit 1
}

$zapretSrc = Join-Path $CacheRoot 'zapret-2.0.0\extracted\zapret-discord-youtube-2.0.0'
$singboxSrc = Join-Path $CacheRoot 'incy-research\sbexe\sing-box-1.14.11-windows-amd64'
$wintunSrc = Join-Path $CacheRoot 'wintun-0.14.1\wintun'

foreach ($file in @(
        (Join-Path $zapretSrc 'bin\winws2.exe'),
        (Join-Path $zapretSrc 'lua\blobs.lua'),
        (Join-Path $singboxSrc 'sing-box.exe'),
        (Join-Path $wintunSrc 'bin\amd64\wintun.dll')
    )) {
    if (-not (Test-Path $file)) {
        throw "В кэше не найден $file. Проверьте -CacheRoot или скачайте движки: perehod.exe daemon --install-engines"
    }
}

$enginesRoot = Join-Path $DataRoot 'engines'
New-Item -ItemType Directory -Force -Path $enginesRoot | Out-Null

Write-Host '==> zapret 2.0.0'
$zapretDst = Join-Path $enginesRoot 'zapret\2.0.0'
if (Test-Path $zapretDst) { Remove-Item -Recurse -Force $zapretDst }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $zapretDst) | Out-Null
Copy-Item -Recurse -Force $zapretSrc $zapretDst
# ipset-all.txt = none (203.0.113.113/32), НЕ пустой (пустой = режим any).
[IO.File]::WriteAllText((Join-Path $zapretDst 'lists\ipset-all.txt'), "203.0.113.113/32`n", [Text.UTF8Encoding]::new($false))
$protected = @(
    'opencode.ai',
    'github.com',
    'api.github.com',
    'raw.githubusercontent.com',
    'githubusercontent.com',
    'yandex.ru',
    'ya.ru',
    'yandex.com',
    'yandex.net',
    'yandex.cloud',
    'gosuslugi.ru',
    'steampowered.com',
    'steamcommunity.com'
)
$protectedText = "# Perehod protected exclude`n" + (($protected -join "`n") + "`n")
[IO.File]::WriteAllText((Join-Path $zapretDst 'lists\protected-exclude.txt'), $protectedText, [Text.UTF8Encoding]::new($false))
# co.uk — для CF-прокси tg-ws-proxy (TLS к CF-доменам зоны .co.uk без обхода обрывается).
[IO.File]::WriteAllText((Join-Path $zapretDst 'lists\list-general-user.txt'), "co.uk`n", [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $zapretDst 'LICENSE.txt'),
    "Flowseal zapret-discord-youtube 2.0.0 (MIT: bol-van 2016-2026, Flowseal 2024-2026; WinDivert LGPLv3/GPLv2).`nSource: https://github.com/Flowseal/zapret-discord-youtube/tree/2.0.0`n",
    [Text.UTF8Encoding]::new($false))

Write-Host '==> sing-box 1.14.11'
$singboxDst = Join-Path $enginesRoot 'sing-box\1.14.11'
if (Test-Path $singboxDst) { Remove-Item -Recurse -Force $singboxDst }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $singboxDst) | Out-Null
Copy-Item -Recurse -Force $singboxSrc $singboxDst

Write-Host '==> wintun 0.14.1'
$wintunDst = Join-Path $enginesRoot 'wintun\0.14.1\wintun'
if (Test-Path $wintunDst) { Remove-Item -Recurse -Force $wintunDst }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $wintunDst) | Out-Null
Copy-Item -Recurse -Force $wintunSrc $wintunDst
Copy-Item -Force (Join-Path $wintunSrc 'bin\amd64\wintun.dll') (Join-Path $singboxDst 'wintun.dll')
if (Test-Path (Join-Path $wintunSrc 'LICENSE.txt')) {
    Copy-Item -Force (Join-Path $wintunSrc 'LICENSE.txt') (Join-Path $singboxDst 'wintun-LICENSE.txt')
}

Write-Host ''
Write-Host "Готово. Движки установлены в $enginesRoot"
Write-Host '  zapret 2.0.0    : bin\winws2.exe, lists\ipset-all.txt=none, lists\protected-exclude.txt'
Write-Host '  sing-box 1.14.11: sing-box.exe + wintun.dll рядом (TUN)'
Write-Host '  wintun 0.14.1   : wintun\bin\amd64\wintun.dll'
Write-Host '  tg-ws-proxy     : не входит в оффлайн-кэш; позже: perehod.exe daemon --install-engines --only tg-ws-proxy'
