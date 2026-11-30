# Builds lanely for Windows, Linux (x86_64, arm64) and macOS (Intel, Apple Silicon) into dist/,
# named the way a hub offers them for download: lanely-<os>-<arch>[.exe].
#
#   .\scripts\build-all.ps1                      # build all five
#   .\scripts\build-all.ps1 -Hub E:\lanely-hub    # ...and copy them into that hub's downloads
#
# Windows builds here; the others build in Docker with cargo-zigbuild (zig as the linker, and the
# macOS SDK that image ships with). Needs Docker Desktop running. Linux builds are static (musl), so
# they run on any distribution. The macOS builds are ad-hoc signed by the linker but not notarized:
# people remove the download quarantine once (the board shows the command).
param([string]$Hub = "")
# Not "Stop": Windows PowerShell treats cargo's progress on stderr as an error. Exit codes are checked.
$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force $dist | Out-Null

Push-Location $root
try {
    cargo build --release -p lanely
    if ($LASTEXITCODE) { throw "Windows build failed" }
    Copy-Item target\release\lanely.exe (Join-Path $dist "lanely-windows-x86_64.exe") -Force

    $targets = @{
        "x86_64-unknown-linux-musl"  = "lanely-linux-x86_64"
        "aarch64-unknown-linux-musl" = "lanely-linux-aarch64"
        "x86_64-apple-darwin"        = "lanely-macos-x86_64"
        "aarch64-apple-darwin"       = "lanely-macos-aarch64"
    }
    $list = ($targets.Keys -join " ")
    docker run --rm -v "${root}:/src" -v lanely-cargo-registry:/usr/local/cargo/registry -w /src `
        -e CARGO_TARGET_DIR=/src/target/cross messense/cargo-zigbuild:latest `
        sh -c "set -e; rustup target add $list >/dev/null; for t in $list; do cargo zigbuild --release -p lanely --target `$t; done"
    if ($LASTEXITCODE) { throw "cross build failed" }
    foreach ($t in $targets.Keys) {
        Copy-Item (Join-Path $root "target\cross\$t\release\lanely") (Join-Path $dist $targets[$t]) -Force
    }
    Get-ChildItem $dist | Select-Object Name, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize

    if ($Hub) {
        $dl = Join-Path $Hub "hub-data\downloads"
        New-Item -ItemType Directory -Force $dl | Out-Null
        Copy-Item (Join-Path $dist "lanely-*") $dl -Force
        "Copied to $dl"
    }
} finally { Pop-Location }
