#!/usr/bin/env bash
set -euo pipefail
[ -d boringssl-libs/lib ] || ./setup-boringssl.sh
cargo build --release
wasm-bindgen --target web --out-dir pkg --out-name rtls \
  target/wasm32-unknown-unknown/release/rtls.wasm
echo "built pkg/rtls.js + pkg/rtls_bg.wasm"
echo "to make the single-file dist: python3 bundle.py"
