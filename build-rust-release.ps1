$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$RustDir = Join-Path $Root "WSLManager-Rust"
$DistDir = Join-Path $Root "dist"
$Version = "2.2.0"

$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin"

# Strip local user home and workspace paths from compiled binary strings (privacy-safe public release)
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/cargo-home --remap-path-prefix=$Root=/src"

Write-Host "==> 1. Stopping running WSLManager instances..." -ForegroundColor Cyan
Get-Process | Where-Object { $_.ProcessName -like "WSLManager*" } | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 350

Write-Host "==> 2. Building ultra-lightweight Rust Native release binary (path-anonymized)..." -ForegroundColor Cyan
Push-Location $RustDir
cargo +stable-x86_64-pc-windows-gnu build --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "Cargo release build failed" }
Pop-Location

Write-Host "==> 3. Packaging Portable EXE & Inno Setup Installer..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

$RelExe = Join-Path $RustDir "target\release\WSLManager.exe"
$PortExe = Join-Path $DistDir "WSLManager-Lite-$Version.exe"
Copy-Item $RelExe $PortExe -Force

$iscc = @(
    "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    & $iscc (Join-Path $Root "installer\WSLManager-Rust.iss")
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
} else {
    Write-Warning "Inno Setup 6 not found; skipped installer build."
}

Write-Host "`n==> Done!" -ForegroundColor Green
Get-ChildItem $DistDir | Select-Object Name, @{N='SizeKB';E={[Math]::Round($_.Length/1KB,1)}} | Format-Table -AutoSize
