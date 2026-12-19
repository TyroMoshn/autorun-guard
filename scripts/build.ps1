Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$manifestPath = Join-Path $repoRoot 'src-tauri\Cargo.toml'
$targetExe = Join-Path $repoRoot 'src-tauri\target\release\autorun-guard.exe'
$distDir = Join-Path $repoRoot 'dist'
$outputExe = Join-Path $distDir 'AutorunGuard.exe'

# Ensure cargo is available, checking the default rustup location if missing from PATH.
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    $cargoExe = Join-Path $cargoBin 'cargo.exe'
    if (Test-Path -LiteralPath $cargoExe) {
        $env:PATH = "$cargoBin;$env:PATH"
    } else {
        throw "cargo was not found in PATH or at '$cargoExe'. Install Rust via https://rustup.rs/ and try again."
    }
}

Write-Host "Building AutorunGuard (release)..."
cargo build --release --manifest-path $manifestPath
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release failed with exit code $LASTEXITCODE."
}

if (-not (Test-Path -LiteralPath $targetExe)) {
    throw "Expected build output not found: '$targetExe'."
}

if (-not (Test-Path -LiteralPath $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}

Copy-Item -LiteralPath $targetExe -Destination $outputExe -Force

$fileInfo = Get-Item -LiteralPath $outputExe
$sizeMb = [Math]::Round($fileInfo.Length / 1MB, 2)
Write-Host ("Built successfully: {0} ({1:N0} bytes / {2:N2} MB)" -f $fileInfo.FullName, $fileInfo.Length, $sizeMb)
