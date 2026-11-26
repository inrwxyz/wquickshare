# Security Policy & Protocol Hardening

## Security Model

WQuickShare implements Google's Nearby Connections / Quick Share protocol locally over LAN TCP and BLE without cloud relays or external accounts.

## Protocol & Application Controls

1. **UKEY2 Handshake Commitment Verification (`src/crypto.rs`)**:
   - During `Ukey2HandshakeSession::process_client_init` and `process_client_finish`, the responder computes the SHA-512 hash of the raw `ClientInit` frame bytes and checks it against `ClientFinished.next_protocol` / `commitment` using constant-time byte comparison (`ct_eq`).
   - Handshakes that fail commitment verification or produce invalid peer P-256 public keys are rejected before session keys are established.

2. **Transport Encryption & Replay / Order Protection (`src/crypto.rs`)**:
   - Shared secrets are derived via P-256 ECDH + HKDF-SHA256, and payloads are protected with AES-256-CBC and HMAC-SHA256 (`Ukey2Session`).
   - `decrypt_secure_message` enforces strictly monotonic inbound sequence numbers (`expected = recv_seq + 1`), using `checked_add(1)` overflow checks and rejecting any out-of-order, duplicated, or replayed packet instead of proceeding.

3. **Bounded Reads & Buffering (`src/client.rs`, `src/server.rs`)**:
   - Pre-authentication framed messages are bounded (`<= 10 MB`), and incoming/outgoing per-file byte chunk buffers are capped (`2 MB`) to guard against memory exhaustion from malformed frames.

4. **Path Traversal & File Collision Protection (`src/server.rs`)**:
   - Incoming filenames and relative sub-directories are sanitized via `sanitize_component` and `safe_relative_dir` (stripping `..`, drive prefixes, rooted components, invalid Windows characters, and reserved names) and resolved with `resolve_unique_path` (`Entry::Vacant`-backed tracking + numeric suffixing).
   - Destination directory updates use `Arc<RwLock<PathBuf>>` for lock-safe updates without race conditions.

5. **Desktop UI Isolation (`src-tauri/tauri.conf.json`, `ui/`)**:
   - Content Security Policy restricts connections strictly to `self`, Tauri IPC (`ipc:`, `http://ipc.localhost`), and local loopback.
   - `ui/app.js` renders peer/device/file metadata using `.textContent` and safe DOM APIs rather than unescaped `innerHTML`.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`@inrwxyz/wquickshare`) with steps to reproduce and affected version.
