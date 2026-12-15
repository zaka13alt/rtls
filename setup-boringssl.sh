#!/usr/bin/env bash
# Fetch the prebuilt BoringSSL static libs for wasm32 (matches boring-sys 5.6.1's vendored tree).
# Source: https://github.com/promova-solutions/boringssl-wasm
set -euo pipefail
DEST="boringssl-libs"
REPO="promova-solutions/boringssl-wasm"
echo "Fetching prebuilt BoringSSL wasm libs into ./$DEST ..."
TAG=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep -oE '"tag_name": *"[^"]+"' | head -1 | cut -d'"' -f4)
echo "latest release: $TAG"
URL=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep -oE '"browser_download_url": *"[^"]+\.tar\.(gz|zst)"' | head -1 | cut -d'"' -f4)
echo "asset: $URL"
mkdir -p "$DEST"; tmp=$(mktemp -d)
curl -fsSL "$URL" -o "$tmp/libs.tar"
tar -xf "$tmp/libs.tar" -C "$DEST" --strip-components=1 || tar -xf "$tmp/libs.tar" -C "$DEST"
echo "done. Expect $DEST/lib/libcrypto.a, $DEST/lib/libssl.a, $DEST/include, $DEST/sysroot"
