#requires -Version 5.1
<#
.SYNOPSIS
Build RustSearchEngine-Setup.exe from the main project release binaries.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$installerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $installerDir
Push-Location $root
try {
    Write-Host '==> Building release payload binaries...'
    & cargo build --release --bin rust-search-engine --bin rse-hotkey --bin rse-search-popup
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $payloadDir = Join-Path $installerDir 'payload'
    if (Test-Path $payloadDir) { Remove-Item -Recurse -Force $payloadDir }
    New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
    foreach ($name in @('rust-search-engine.exe', 'rse-hotkey.exe', 'rse-search-popup.exe')) {
        Copy-Item (Join-Path $root "target\release\$name") (Join-Path $payloadDir $name) -Force
    }

    Write-Host '==> Building self-contained installer...'
    & cargo build --release --manifest-path (Join-Path $installerDir 'Cargo.toml') --target-dir (Join-Path $root 'target\installer')
    if ($LASTEXITCODE -ne 0) { throw "installer cargo build failed with exit code $LASTEXITCODE" }

    $distDir = Join-Path $root 'dist'
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $built = Join-Path $root 'target\installer\release\rse-installer.exe'
    $out = Join-Path $distDir 'RustSearchEngine-Setup.exe'
    Copy-Item $built $out -Force
    $item = Get-Item $out
    $hash = (Get-FileHash $out -Algorithm SHA256).Hash
    Write-Host ''
    Write-Host "Installer built: $($item.FullName)"
    Write-Host ("Size: {0:N0} bytes ({1:N2} MB)" -f $item.Length, ($item.Length / 1MB))
    Write-Host "SHA256: $hash"
}
finally {
    Pop-Location
}
