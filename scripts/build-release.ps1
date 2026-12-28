<#
.SYNOPSIS
    Сборка релизного архива Perehod для Windows x64.

.DESCRIPTION
    Запускает `cargo build --release --offline`, гейты `scripts\check.ps1` (если не указан -SkipCheck) и
    собирает `dist\perehod-<версия>-win64.zip`:
      * install.cmd / uninstall.cmd (запуск в один клик, сами запрашивают права администратора)
      * bin\perehod-daemon.exe, perehod-ui.exe, perehod-ctl.exe
      * assets\seed\** (engines.json, services.json, profiles\*.json, ...)
      * scripts\*.ps1 (install.ps1, uninstall.ps1, prepare-offline-engines.ps1 и служебные)
      * docs\** (INSTALL.md, THIRD_PARTY.md, ...), README.md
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

& cargo build --release --offline
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release --offline завершился с кодом $LASTEXITCODE"
}

$version = '0.1.0'
$cargoToml = Get-Content (Join-Path $RepoRoot 'Cargo.toml') -Raw
if ($cargoToml -match '(?ms)\[workspace\.package\].*?version\s*=\s*"([^"]+)"') {
    $version = $Matches[1]
}
$distRoot = Join-Path $RepoRoot 'dist'
$packageName = "perehod-$version-win64"
$stageRoot = Join-Path $env:TEMP "perehod-release-$PID"
$stage = Join-Path $stageRoot $packageName
if (Test-Path -LiteralPath $stageRoot) { Remove-Item -Recurse -Force -LiteralPath $stageRoot }

try {
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin'), (Join-Path $stage 'scripts'), (Join-Path $stage 'docs'), (Join-Path $stage 'assets\seed') | Out-Null

    foreach ($exe in @('perehod-daemon.exe', 'perehod-ui.exe', 'perehod-ctl.exe')) {
        $src = Join-Path $RepoRoot "target\release\$exe"
        if (-not (Test-Path -LiteralPath $src)) { throw "Не найден $src" }
        Copy-Item -LiteralPath $src -Destination (Join-Path $stage "bin\$exe")
    }
    Copy-Item -Recurse -Force -Path (Join-Path $RepoRoot 'assets\seed\*') -Destination (Join-Path $stage 'assets\seed')
    $scriptFiles = @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'scripts') -Filter '*.ps1' -File)
    if ($scriptFiles.Count -eq 0) { throw 'В scripts\ не найдено ни одного .ps1' }
    foreach ($scriptFile in $scriptFiles) {
        Copy-Item -LiteralPath $scriptFile.FullName -Destination (Join-Path $stage "scripts\$($scriptFile.Name)")
    }
    foreach ($cmdName in @('install.cmd', 'uninstall.cmd')) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot $cmdName) -Destination (Join-Path $stage $cmdName)
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'README.md') -Destination (Join-Path $stage 'README.md')
    Copy-Item -Recurse -Force -Path (Join-Path $RepoRoot 'docs\*') -Destination (Join-Path $stage 'docs')

    New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
    $zipPath = Join-Path $distRoot "$packageName.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -Force -LiteralPath $zipPath }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
}
finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -Recurse -Force -LiteralPath $stageRoot -ErrorAction SilentlyContinue
    }
}
Write-Host ("Готово: {0}" -f $zipPath)
Write-Host ("Версия: {0}" -f $version)
