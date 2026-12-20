# Changelog

All notable changes to AutorunGuard will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-20

### Added
- `storage_save_error` event for failed database writes.
- Bulk block action (`#btnBulkBlock` / `event.bulk_blocked`) for multi-selected entries.
- Cross-UIPI single-instance focus listener so a standard-user launch can bring an elevated instance to the foreground.
- Full validation for all locale files in CI.
- Expanded Rust unit test suite (19+ tests).
- Inspector drawer ARIA labels.

### Fixed
- Elevated single-instance mutex `ERROR_ACCESS_DENIED` bypass.
- Added SDDL security descriptor for the cross-UIPI show-window event.
- Prevented infinite `Tampered` re-enforcement toast and event flood.
- Fixed transient OS watcher arm failure recovery and pending-watch starvation.
- Made `short_hash` UTF-8 safe.
- Handled `<Enabled>0</Enabled>` XML trigger values in Task Scheduler parsing.
- Fixed `explorer.exe /select,` quoting for paths containing spaces.
- Truncated `safe_name` for quarantine temporary files to avoid overly long filenames.
- Switched CI locale key parity check to case-sensitive (`Ordinal`) comparison.
- Avoided running a full COM scan on theme or language changes.
- Reworded `error.self_autostart_admin_required` neutrally for both enabling and disabling the elevated autostart task.
- Fixed poll interval parsing so `0` clamps to `1` instead of falling back to `5`.
- Added delete tooltips (`action.delete_forever_tooltip`) to `Pending` and `Blocked` entry delete buttons.

## [0.3.0] - 2026-12-19

### Added
- Native Windows Task Scheduler 2.0 COM integration (`tasks_com.rs`), eliminating `powershell.exe` and `schtasks.exe` subprocess calls.
- Event-driven OS watcher (`watcher.rs`) using `RegNotifyChangeKeyValue`, `FindFirstChangeNotificationW`, and `WaitForMultipleObjects` with 250 ms debounce and `tokio::sync::Notify` wakeup.
- SHA-256 `(len, mtime)` file hash cache for Startup folders with safety window for recent writes.
- Master-Detail UI redesign with Inspector Drawer, word-level tamper diff highlighting, sorting (`Status` / `Name` / `Recently seen`), multi-select bulk actions, theme switcher (`System` / `Dark` / `Light`), and JSON whitelist import.
- Multi-language UI with embedded dictionaries: complete **English (`en`)** and **Russian (`ru`)** translations (286 keys), plus 6 community-ready templates (`de`, `es`, `fr`, `zh-CN`, `ja`, `pt-BR`) with explicit fallback to English.
- Live localization for the system tray menu, tray tooltip, and window title when switching languages.
- Structured `GuardEvent` and `AppError` types with localization keys and parameter maps so logs and errors render in the active language.
- Localization contributor guide in `locales/README.md`.
- GitHub Actions CI/Release workflow (`cargo test`, `cargo clippy --all-targets -- -D warnings`, release build) and open-source documentation (`README.md`, `README.ru.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, MIT `LICENSE`).

### Fixed
- Single-instance window focusing now uses a locale-independent Win32 window property (`AutorunGuard.MainWindow`) instead of matching a localized window title.
- Fixed an index-shift bug during scan reconciliation where inserting a newly detected entry shifted cached `state.entries` indices, causing neighboring entries to be overwritten and falsely flagged/blocked as tampered. Added a regression unit test.
- Hardened `import_json`, `enforcer`, `watcher`, and `tasks_com`: path/ID/quarantine containment validation, Win32 handle teardown ordering, `E_ACCESSDENIED` handling in `task_exists`, safe temporary-file quarantine rollback, failed COM scan preservation of task presence, partial-failure reporting in `bulk_action`, and `repeat_detected` transition/alerting.
- UI fixes: eliminated duplicate `refreshSnapshot()` on `guard-alert`, added `state-updated` debouncing, preserved scroll/selection across renders, disabled controls during IPC calls, handled clipboard errors, and added tab ARIA attributes and modal focus trap.

## [0.2.0]

### Added
- Expanded monitoring and stabilization across registry Run/RunOnce (HKCU, HKLM, WOW6432Node), Startup folders (user and all users), and Windows Task Scheduler (Logon/Boot triggers).
- Command and SHA-256 tamper detection with accept or registry rollback options.
- Reversible Startup folder quarantine with `.quarantined` suffix.
- System tray integration, native Windows toast notifications, one-click UAC elevation relaunch, and optional self-autostart (`HighestAvailable` Task Scheduler task when elevated, `HKCU\Run` otherwise).
- Atomic `whitelist.json` saves with automatic timestamped corrupted-file backups and JSON export.

## [0.1.0]

### Added
- Initial Rust + Tauri v2 desktop prototype for Windows 10/11 whitelist-based autorun monitoring and management.
