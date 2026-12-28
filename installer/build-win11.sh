#!/usr/bin/env bash
set -euo pipefail

# Build npcap-rust user-mode artifacts (Windows 11 x64 GNU cross-compile),
# kernel-mode npcap.sys (Windows 11 x64 MSVC + WDK 10.0.26100.0), and the
# self-contained Windows 11 installer (npcap-rust-setup.exe).

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist/windows11-x64"
mkdir -p "$DIST"

echo "[1/5] Running Linux unit tests and no_std check..."
cargo check --manifest-path "$ROOT/Cargo.toml" -p npcap-common --no-default-features
cargo test --manifest-path "$ROOT/Cargo.toml" --workspace

echo "[2/5] Cross-compiling user-mode DLL and EXEs (x86_64-pc-windows-gnu)..."
cargo build --manifest-path "$ROOT/Cargo.toml" --release --target x86_64-pc-windows-gnu --workspace

cp "$ROOT/target/x86_64-pc-windows-gnu/release/packet.dll" "$DIST/Packet.dll"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/wpcap.dll" "$DIST/wpcap.dll"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/NpcapQuery.exe" "$DIST/NpcapQuery.exe"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/NpcapHelper.exe" "$DIST/NpcapHelper.exe"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/WlanHelper.exe" "$DIST/WlanHelper.exe"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/NPFInstall.exe" "$DIST/NPFInstall.exe"

echo "[3/5] Copying Windows 11 INF manifests..."
cp "$ROOT/installer/npcap.inf" "$DIST/npcap.inf"
cp "$ROOT/installer/npcap_wfp.inf" "$DIST/npcap_wfp.inf"

echo "[4/5] Building kernel driver npcap.sys via Windows Rust + WDK 10.0.26100.0..."
WIN_CARGO="/mnt/c/Users/av4t/.cargo/bin/cargo.exe"
if [[ -x "$WIN_CARGO" ]]; then
    WDK_LIB='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64'
    MSVC_LIB='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\lib\x64'
    export LIB="$WDK_LIB;$MSVC_LIB"
    export WSLENV="LIB${WSLENV:+:$WSLENV}"
    (cd "$ROOT/crates/npcap-npf-sys" && "$WIN_CARGO" build --release --target x86_64-pc-windows-msvc < /dev/null)
    cp "$ROOT/crates/npcap-npf-sys/target/x86_64-pc-windows-msvc/release/npcap.dll" "$DIST/npcap.sys"
else
    echo "Skipped npcap.sys (Windows cargo.exe not found)."
fi

echo "[5/5] Building self-contained installer npcap-rust-setup.exe & release archive..."
cargo test --manifest-path "$ROOT/crates/npcap-setup/Cargo.toml"
cargo build --manifest-path "$ROOT/crates/npcap-setup/Cargo.toml" --release --target x86_64-pc-windows-gnu
cp "$ROOT/crates/npcap-setup/target/x86_64-pc-windows-gnu/release/npcap-rust-setup.exe" "$ROOT/dist/npcap-rust-setup.exe"

python3 -c '
import zipfile, pathlib
src = pathlib.Path("'"$DIST"'")
with zipfile.ZipFile("'"$ROOT/dist/npcap-rust-windows11-x64.zip"'", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(src.iterdir()):
        if f.is_file(): z.write(f, f.name)
'
(cd "$ROOT/dist" && sha256sum npcap-rust-setup.exe npcap-rust-windows11-x64.zip windows11-x64/* > SHA256SUMS.txt)

ls -lh "$ROOT/dist" "$DIST"
