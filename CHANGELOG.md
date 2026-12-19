# Changelog

All notable changes to AutorunGuard will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Multi-language UI with embedded dictionaries: complete **English (`en`)** and **Russian (`ru`)** translations, plus 6 community-ready templates (`de`, `es`, `fr`, `zh-CN`, `ja`, `pt-BR`) with explicit fallback to English.
- Live localization for the system tray menu, tray tooltip, and window title when switching languages.
- Structured `GuardEvent` and `AppError` types with localization keys and parameter maps so logs and errors render in the active language.
- Localization contributor guide in `locales/README.md`.
- GitHub Actions CI/Release workflow configuration and open-source documentation (`README.md`, `README.ru.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, MIT `LICENSE`).

### Fixed
- Single-instance window focusing now uses a locale-independent Win32 window property (`AutorunGuard.MainWindow`) instead of matching a localized window title.
- Fixed an index-shift bug during scan reconciliation where inserting a newly detected entry shifted cached `state.entries` indices, causing neighboring entries to be overwritten and falsely flagged/blocked as tampered. Added a regression unit test.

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
