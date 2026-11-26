# ⚡ wquickshare

A lightweight, native Rust implementation of Quick Share (Nearby Share) for Windows — available as a **Windows 11 Desktop UI (Tauri 2)**, a **command-line tool (`wquickshare`)**, and an **embeddable Rust library**. Send and receive files or folders between your Windows PC and nearby Android, Windows, or ChromeOS devices over your local network.

> Unofficial project, not affiliated with Google. Quick Share is a trademark of Google LLC.

---

## Features

- Works with the official Quick Share on Android, Windows, and ChromeOS
- **Desktop GUI (`src-tauri` + `ui/`)**: Native Windows 11-inspired interface with nearby device scanning, visibility mode switching (`Everyone`, `Temp`, `Hidden`), incoming PIN confirmation dialogs, save-folder picker, and live transfer progress
- **CLI & Rust Engine**: Receive (`receive`) and send (`send`) files and whole folders, or embed `QuickShareEngine` in another Rust/Tauri application
- **End-to-End Encrypted Protocol**: UKEY2 P-256 ECDH handshake with `client_commitment` SHA-512 verification, HKDF key derivation, AES-256-CBC transport encryption, HMAC-SHA256 authentication, and strict sequence-number replay rejection
- **Discovery**: mDNS (`_FC9F5ED42C8A._tcp.local.`) advertiser & scanner, plus WinRT BLE Fast Initiation beacons to wake nearby Android phones
- **Safe File Reception**: Path-traversal sanitization, collision-free unique naming, bounded pre-auth frames, and pause / resume / cancel transfer controls

> **Note on speed:** Transfers currently run over your existing Wi-Fi / LAN TCP link without the Wi-Fi Direct / hotspot bandwidth upgrade the official app uses (typically around 2–3 MB/s in testing).

For architecture and security details, see [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md).

---

## Quick Start

### Desktop App (Tauri 2)

```bash
# Run clippy & build the Windows desktop app and installers (.exe / .msi)
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
cargo tauri build
```

Built installers are generated under `src-tauri/target/release/bundle/`.

### CLI Build & Usage

Install [Rust](https://rustup.rs/), then:

```bash
cargo build --release
```

The CLI binary will be at `target/release/wquickshare.exe`.

```bash
# Make your PC visible (default port 52345, saves to ~/Downloads)
wquickshare receive

# Custom device name and save folder
wquickshare receive --name "My Office PC" --dir "D:\Shared"

# Accept transfers without the confirmation prompt
wquickshare receive --auto-accept

# Scan for nearby devices
wquickshare scan --timeout 15

# Send files or folders
wquickshare send 192.168.1.150:52345 photo.jpg document.pdf "My Folder"
```

---

## Using as a Rust Library

Add it to your `Cargo.toml`:

```toml
[dependencies]
wquickshare = { path = "../wquickshare" }
```

Example: start a receiver.

```rust
use std::path::PathBuf;
use std::sync::Arc;
use wquickshare::{QuickShareEngine, events};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    events::add_listener(|evt| {
        println!("QuickShare Event: {:?}", evt);
    });

    let engine = Arc::new(QuickShareEngine::new(
        Some("Rust Receiver".to_string()),
        Some(PathBuf::from(r"C:\Downloads")),
    ));

    engine.start_server(52345).await?;
    tokio::signal::ctrl_c().await?;
    engine.stop_server().await?;
    Ok(())
}
```

---

## Testing & Verification

```bash
cargo test
cargo clippy -- -D warnings
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
```

---

## Project Layout

```
wquickshare/
├── Cargo.toml          # Core engine & CLI crate manifest
├── build.rs            # Compiles protocol buffers via prost-build
├── proto/              # Quick Share wire protocol definitions (Google, Apache-2.0)
├── src/                # Core Quick Share engine & CLI
│   ├── ble.rs          # BLE Fast Initiation advertiser (WinRT)
│   ├── client.rs       # Outgoing UKEY2 & file transfer client
│   ├── console.rs      # Pause / resume / cancel input control
│   ├── crypto.rs       # UKEY2 handshake, ECDH, AES-256-CBC, HMAC-SHA256
│   ├── engine.rs       # High-level QuickShareEngine API
│   ├── events.rs       # Broadcast event bus
│   ├── lib.rs          # Library exports
│   ├── main.rs         # Command-line interface
│   ├── mdns.rs         # mDNS advertiser and scanner
│   ├── protos.rs       # Generated protobuf bindings
│   └── server.rs       # Incoming TCP server & sanitized file receiver
├── src-tauri/          # Windows Desktop Tauri 2 application wrapper
│   ├── Cargo.toml
│   ├── tauri.conf.json
│   └── src/main.rs     # Tauri IPC commands & window setup
└── ui/                 # Vanilla HTML/CSS/JS desktop frontend
    ├── index.html
    ├── app.js
    └── style.css
```

---

## Third-party

The protocol definitions in `proto/` come from Google's Nearby project and are licensed under the Apache License 2.0. Their original license headers are kept unchanged.

---

## License

GPL-3.0-or-later. See the [LICENSE](LICENSE) file.
