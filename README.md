# rtls

A browser-side TLS+HTTP/2 client that emits a real **Chrome** network fingerprint,
compiled from Rust to WebAssembly. Built to be used as a
[Scramjet](https://github.com/MercuryWorkshop/scramjet) / [proxy-transports](https://github.com/MercuryWorkshop/proxy-transports) transport so that
proxied requests present the same JA4 + HTTP/2 (akamai) fingerprint a stock Chrome
does, instead of the generic fingerprint of a JS/Go/OpenSSL transport.

## Why

Anti-bot systems (e.g. Cloudflare Turnstile) score the **consistency** between the
browser identity (User-Agent / client hints) and the transport fingerprint (TLS JA4,
HTTP/2 SETTINGS/WINDOW/priority). A proxied request whose UA says "Chrome 1xx" but whose
TLS handshake looks like Go/rustls/OpenSSL is an instant contradiction. `rtls` removes
that contradiction by doing the handshake with **BoringSSL** (the same library Chrome
uses) configured to match a current Chrome build.

## What it produces

- **JA4:** `t13d1516h2_8daaf6152771_d8a2da3f94cd` (Chrome 138–144 class)
- **HTTP/2 akamai:** `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`
  (hash `52d84b11737d980aef856699f885ca86`)
- X25519MLKEM768 key share, GREASE, permuted extensions, brotli cert decompression,
  OCSP stapling, SCT, ALPS (`h2`), ECH GREASE.

## How it works

BoringSSL is compiled for `wasm32-unknown-unknown` using the prebuilt static libraries
from [promova-solutions/boringssl-wasm](https://github.com/promova-solutions/boringssl-wasm)
(same API level as `boring-sys` 5.6.1's vendored tree — no source changes). The module
is sans-I/O: bytes move through BoringSSL memory BIOs, and the host supplies a raw TCP
socket (over a Wisp stream). A minimal HTTP/2 implementation on top does connection
pooling + stream multiplexing, response decompression (gzip/deflate/br/zstd), and
Chrome's SETTINGS/WINDOW_UPDATE/pseudo-header order.

`getentropy` → `crypto.getRandomValues`, `gettimeofday` → `Date.now()` are provided by
the module so BoringSSL has no OS dependency.

## Build

```sh
./setup-boringssl.sh     # fetch prebuilt BoringSSL wasm libs into ./boringssl-libs
./build.sh               # cargo build + wasm-bindgen -> pkg/
python3 bundle.py        # pkg/ + js/ -> dist/rtls.all.js + dist/rtls.wasm
```

Toolchain: Rust (wasm32-unknown-unknown target), `wasm-bindgen-cli`, clang (`LIBCLANG_PATH`).

## Use

`dist/` is self-contained: `rtls.all.js` (all JS inlined) + `rtls.wasm`.

```js
import RtlsTransport from './rtls.all.js';
const t = new RtlsTransport({ wisp: 'wss://your-wisp-endpoint/' });
await t.init();
const res = await t.request(new URL('https://example.com/'), 'GET', null,
  [['user-agent', 'Mozilla/5.0 ... Chrome/140.0.0.0 ...'], ['accept', '*/*']]);
// res = { body: ArrayBuffer, headers: [[name,value]], status, statusText }
```

The transport interface (`init`, `meta`, `request`, `connect`) matches proxy-transports so it can
drop into a Scramjet build. Pair it with a plugin that aligns `navigator.userAgent` /
client hints to the same Chrome version the fingerprint targets.

## Layout

- `src/lib.rs` — the Rust engine (BoringSSL config + sans-io TLS + HTTP/2)
- `js/rtls-transport.js` — proxy-transports-style transport wrapper (modular)
- `js/wispjs.mjs` — Wisp client (vendored)
- `dist/` — single-file build (`rtls.all.js` + `rtls.wasm`)
- `bundle.py` — assembles `dist/` from `pkg/` + `js/`

## License

MIT
