# Build npcap-rust natively on Windows 11 (MSVC + WDK 10.0.26100.0)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist\windows11-x64"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

Write-Host "[1/4] Building user-mode workspace (x86_64-pc-windows-msvc)..."
cargo build --manifest-path (Join-Path $Root "Cargo.toml") --release --target x86_64-pc-windows-msvc --workspace

Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\packet.dll") (Join-Path $Dist "Packet.dll") -Force
Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\wpcap.dll") (Join-Path $Dist "wpcap.dll") -Force
Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\NpcapQuery.exe") (Join-Path $Dist "NpcapQuery.exe") -Force
Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\NpcapHelper.exe") (Join-Path $Dist "NpcapHelper.exe") -Force
Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\WlanHelper.exe") (Join-Path $Dist "WlanHelper.exe") -Force
Copy-Item (Join-Path $Root "target\x86_64-pc-windows-msvc\release\NPFInstall.exe") (Join-Path $Dist "NPFInstall.exe") -Force

Write-Host "[2/4] Copying INF manifests..."
Copy-Item (Join-Path $Root "installer\npcap.inf") (Join-Path $Dist "npcap.inf") -Force
Copy-Item (Join-Path $Root "installer\npcap_wfp.inf") (Join-Path $Dist "npcap_wfp.inf") -Force

Write-Host "[3/4] Building kernel driver npcap.sys (WDK 10.0.26100.0)..."
$WdkKmLib = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64"
$env:LIB = "$WdkKmLib;$env:LIB"
cargo build --manifest-path (Join-Path $Root "crates\npcap-npf-sys\Cargo.toml") --release --target x86_64-pc-windows-msvc
Copy-Item (Join-Path $Root "crates\npcap-npf-sys\target\x86_64-pc-windows-msvc\release\npcap.dll") (Join-Path $Dist "npcap.sys") -Force

Write-Host "[4/4] Building self-contained installer npcap-rust-setup.exe & release archive..."
cargo build --manifest-path (Join-Path $Root "crates\npcap-setup\Cargo.toml") --release --target x86_64-pc-windows-msvc
Copy-Item (Join-Path $Root "crates\npcap-setup\target\x86_64-pc-windows-msvc\release\npcap-rust-setup.exe") (Join-Path $Root "dist\npcap-rust-setup.exe") -Force
Compress-Archive -Path (Join-Path $Dist "*") -DestinationPath (Join-Path $Root "dist\npcap-rust-windows11-x64.zip") -Force

$sumFiles = @(
    (Join-Path $Root "dist\npcap-rust-setup.exe"),
    (Join-Path $Root "dist\npcap-rust-windows11-x64.zip")
) + (Get-ChildItem $Dist -File | Sort-Object Name | ForEach-Object { $_.FullName })
$sumFiles | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 $_).Hash.ToLower()
    $n = Split-Path -Leaf $_
    "$h  $n"
} | Set-Content -Path (Join-Path $Root "dist\SHA256SUMS.txt") -Encoding ascii

Get-ChildItem (Join-Path $Root "dist")
Get-ChildItem $Dist
