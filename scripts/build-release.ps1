<#
.SYNOPSIS
    Сборка релизного архива Perehod для Windows x64.

.DESCRIPTION
    Запускает `cargo build --release`, гейты `scripts\check.ps1` (если не указан -SkipCheck) и
    собирает `dist\perehod-<версия>-win64.zip`:
      * install.cmd / uninstall.cmd (запуск в один клик, сами запрашивают права администратора)
      * bin\perehod-daemon.exe, perehod-ui.exe, perehod-ctl.exe
      * assets\seed\** (engines.json, services.json, profiles\*.json)
      * scripts\install.ps1, uninstall.ps1, prepare-offline-engines.ps1
      * README.md, docs\INSTALL.md, docs\THIRD_PARTY.md
    Бинари движков (winws2, sing-box, wintun, tg-ws-proxy) не входят — их ставит установщик.

.PARAMETER SkipCheck
    Не запускать scripts\check.ps1 перед сборкой.
#>
[CmdletBinding()]
param(
    [switch]$SkipCheck
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

if (-not $SkipCheck) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'check.ps1')
    if ($LASTEXITCODE -ne 0) {
        throw "scripts\check.ps1 завершился с кодом $LASTEXITCODE"
    }
}

& cargo build --release
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release завершился с кодом $LASTEXITCODE"
}

$version = '0.1.0'
$cargoToml = Get-Content (Join-Path $RepoRoot 'Cargo.toml') -Raw
if ($cargoToml -match '(?ms)\[workspace\.package\].*?version\s*=\s*"([^"]+)"') {
    $version = $Matches[1]
}
$distRoot = Join-Path $RepoRoot 'dist'
$packageName = "perehod-$version-win64"
$stage = Join-Path $env:TEMP "perehod-release-$PID\$packageName"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin'), (Join-Path $stage 'assets'), (Join-Path $stage 'scripts'), (Join-Path $stage 'docs') | Out-Null

foreach ($exe in @('perehod-daemon.exe', 'perehod-ui.exe', 'perehod-ctl.exe')) {
    $src = Join-Path $RepoRoot "target\release\$exe"
    if (-not (Test-Path $src)) { throw "Не найден $src" }
    Copy-Item $src (Join-Path $stage "bin\$exe")
}
Copy-Item -Recurse (Join-Path $RepoRoot 'assets\seed') (Join-Path $stage 'assets\seed')
foreach ($scriptName in @('install.ps1', 'uninstall.ps1', 'prepare-offline-engines.ps1')) {
    Copy-Item (Join-Path $RepoRoot "scripts\$scriptName") (Join-Path $stage "scripts\$scriptName")
}
foreach ($cmdName in @('install.cmd', 'uninstall.cmd')) {
    Copy-Item (Join-Path $RepoRoot $cmdName) (Join-Path $stage $cmdName)
}
Copy-Item (Join-Path $RepoRoot 'README.md') (Join-Path $stage 'README.md')
Copy-Item (Join-Path $RepoRoot 'docs\INSTALL.md') (Join-Path $stage 'docs\INSTALL.md')
Copy-Item (Join-Path $RepoRoot 'docs\THIRD_PARTY.md') (Join-Path $stage 'docs\THIRD_PARTY.md')

New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
$zipPath = Join-Path $distRoot "$packageName.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
Write-Host ("Готово: {0}" -f $zipPath)
Write-Host ("Версия: {0}" -f $version)
