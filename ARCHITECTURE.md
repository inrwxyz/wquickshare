# Architecture Overview

WQuickShare is split into two layers: a portable, framework-free Rust core crate (`wquickshare`) and an optional Tauri 2 desktop GUI wrapper (`src-tauri/` + `ui/`).

## 1. Core Crate (`src/`)

- **`engine.rs` (`QuickShareEngine`)**: Coordinates server startup/shutdown, visibility state (`Everyone` / `Temp` / `Hidden`), discovery scanning, transfer initiation, and shared `downloads_dir` (`Arc<RwLock<PathBuf>>`).
- **`mdns.rs` & `ble.rs`**:
  - `MdnsAdvertiser` / discovery scanner handles `_FC9F5ED42C8A._tcp.local.` TXT/NSD endpoint records (`EndpointInfo`) and peer tracking.
  - `ble.rs` emits WinRT BLE Fast Initiation advertisements on Windows to wake nearby Android Quick Share receivers.
- **`crypto.rs`**: Implements UKEY2 P-256 ECDH handshake, SHA-512 client commitment verification, HKDF-SHA256 key derivation, AES-256-CBC + HMAC-SHA256 framing, and 4-digit pairing PIN generation.
- **`server.rs` & `client.rs`**: Async `tokio` TCP listener and sender implementing Nearby Connections framing, transfer offer confirmation/auto-accept, chunked streaming, pause/resume/cancel signaling (`console.rs`), and sanitized file persistence.
- **`events.rs`**: Thread-safe event bus delivering typed `QuickShareEvent` notifications (`DeviceFound`, `IncomingOffer`, `TransferProgress`, `TransferComplete`, etc.) to CLI handlers, desktop UI, or host apps (such as Inex Island).
- **`protos.rs` & `proto/`**: Compiled via `build.rs` (`prost-build` + `protoc-bin-vendored`) from Google Nearby `.proto` definitions.

## 2. Desktop Application (`src-tauri/` & `ui/`)

- **`src-tauri/src/main.rs`**: Wraps `wquickshare::engine::get_engine()`, forwards `QuickShareEvent` streams to the WebView as `qs-event`, and exposes commands (`get_status`, `start_server`, `stop_server`, `start_scan`, `stop_scan`, `respond_offer`, `control_transfer`, `pick_files`, `choose_save_dir`, `send_files`, etc.).
- **`ui/` (`index.html`, `app.js`, `style.css`)**: Lightweight vanilla HTML/CSS/JS frontend (no React or bundler overhead) providing device radar/scanning, drag-and-drop file sending, visibility selection, PIN verification modals, and Settings.

## 3. Verification

- **Unit Tests**: `cargo test` runs `crypto.rs` UKEY2/replay tests and `server.rs` path-sanitization/collision tests.
- **Static Analysis**: Both the root crate and `src-tauri/` enforce `cargo clippy -- -D warnings`.
