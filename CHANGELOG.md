# Changelog

All notable changes to WQuickShare are documented in this file.

## [0.2.0] - 2026-11-26

### Added
- Windows 11-inspired Tauri 2 Desktop GUI (`src-tauri/` + `ui/`) alongside CLI & library crates.
- `choose_save_dir` native folder picker command and settings save-folder control (`#rowFolder`).
- Unit test suite in `src/crypto.rs` and `src/server.rs` (`cargo test`).
- Engineering documentation (`ARCHITECTURE.md`, `SECURITY.md`) and GitHub Actions CI (`.github/workflows/ci.yml`).

### Security & Reliability
- Added `UKEY2` `client_commitment` SHA-512 verification with constant-time comparison (`ct_eq`) in `src/crypto.rs`.
- Enforced strict inbound `sequence_number` replay/order rejection and `checked_add(1)` overflow checks in `decrypt_secure_message`.
- Added 10 MB pre-auth frame size bounds and 2 MB per-file chunk buffer caps in `client.rs` / `server.rs`.
- Hardened incoming file path sanitization (`sanitize_component`, `safe_relative_dir`, `resolve_unique_path`) and thread-safe `downloads_dir` (`Arc<RwLock<PathBuf>>`).
- Removed dead scan stubs from `mdns.rs` and resolved all `cargo clippy -- -D warnings` lints across root and desktop targets.

## [0.1.0] - 2026-11-20

### Added
- Initial native Rust Quick Share / Nearby Share CLI and library implementation.
