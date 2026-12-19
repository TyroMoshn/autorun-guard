<p align="center">
  <img src="src-tauri/icons/icon.png" alt="AutorunGuard" width="96" />
</p>

<h1 align="center">AutorunGuard</h1>

<p align="center">
  A lightweight Windows 10/11 autorun whitelist guardian built with Rust and Tauri v2.<br />
  No Node.js, no telemetry, no silent surprises.
</p>

<p align="center">
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4?style=flat-square" />
  <img alt="Tech: Rust + Tauri v2" src="https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri%20v2-DEA584?style=flat-square" />
  <a href="https://github.com/TyroMoshn/autorun-guard/actions/workflows/build.yml"><img alt="CI build status" src="https://github.com/TyroMoshn/autorun-guard/actions/workflows/build.yml/badge.svg" /></a>
  <a href="https://github.com/TyroMoshn/autorun-guard/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/TyroMoshn/autorun-guard?style=flat-square" /></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green?style=flat-square" /></a>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a>
</p>

---

Apps love sneaking into Windows startup. Installers register Run keys, updaters drop shortcuts into Startup folders, and background helpers schedule logon tasks — often without asking.

**AutorunGuard** protects Windows startup using a **whitelist** model. On first run it snapshots what already starts with your PC so nothing breaks. From then on, it watches for new, returning, or tampered entries and lets you stay in control.

## Features

- **Safe initial baseline** — scans existing autorun entries on first run to build your starting `whitelist.json` without breaking your system.
- **One-click control** — allow, disable, block, or permanently delete any entry. Disabled registry entries stay backed up in `whitelist.json`, and Startup folder files are moved into reversible quarantine with a `.quarantined` suffix so they cannot be run by accident.
- **Strict Whitelist mode** — optional background auto-blocking (on by default) that catches new or previously disabled entries trying to come back, quarantines or removes them, and alerts you.
- **Tamper detection** — monitors both launch commands and file SHA-256 hashes for allowed entries. If something changes, you can accept the new version or restore the original command (restore is supported for registry entries).
- **Non-blocking system hints** — recognizes common Windows and security components (`SecurityHealth`, `ctfmon`, Windows Defender, audio drivers, and AutorunGuard itself) and marks them with subtle badges without locking you out of any action.
- **System tray and native alerts** — minimizes to tray, provides a quick "Scan now" action, updates tray menu text live when you switch languages, and sends native Windows toast notifications.
- **One-click UAC elevation** — relaunches as Administrator when you need to modify `HKLM`, All Users Startup folder, or Task Scheduler entries.
- **Optional self-autostart** — starts minimized (`--minimized`) via a `HighestAvailable` Task Scheduler logon task when enabled as Administrator, or via `HKCU\Run` otherwise.
- **Safe local storage** — atomic `whitelist.json` writes, automatic timestamped backup if the state file is ever corrupted, and one-click JSON export.
- **Single-instance protection** — uses a Windows named mutex and focuses the existing window if launched again.

## Monitored autorun sources

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- `HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- Current user Startup folder (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
- All users Startup folder (`%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup`)
- Windows Task Scheduler (third-party tasks with Logon / Boot triggers; optional toggle in settings)

## Privacy and security

- **Offline by design** — no telemetry, no analytics, no account, no cloud sync, no auto-updater phone-home.
- **Strict CSP** — the WebView2 UI runs with `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost`. No remote scripts or external network requests.
- **Local-only checks** — all scanning, SHA-256 hashing, state storage, and quarantine happen strictly on your machine.

## Languages

| Language | Code | Status |
| --- | --- | --- |
| English | `en` | Complete (100%) |
| Русский | `ru` | Complete (100%) |
| Deutsch | `de` | Template (fallback to English) |
| Español | `es` | Template (fallback to English) |
| Français | `fr` | Template (fallback to English) |
| 简体中文 | `zh-CN` | Template (fallback to English) |
| 日本語 | `ja` | Template (fallback to English) |
| Português (Brasil) | `pt-BR` | Template (fallback to English) |

Missing keys explicitly fall back to English in both the Rust backend and the UI. Want to translate or add a language? See [`locales/README.md`](locales/README.md).

## Install

Download the latest build from [GitHub Releases](https://github.com/TyroMoshn/autorun-guard/releases/latest).

Release artifacts are built automatically by GitHub Actions whenever a `v*` tag is pushed. Until the first tagged release is published, build AutorunGuard locally using the instructions below.

## Build from source

AutorunGuard uses a plain HTML/CSS/JS frontend embedded by Tauri — **no Node.js or npm is required** to build or run it.

### Prerequisites

- Windows 10 or Windows 11
- [Rust](https://rustup.rs/) with the MSVC toolchain
- Visual Studio C++ Build Tools (Desktop development with C++)
- Microsoft Edge WebView2 Runtime (preinstalled on Windows 10/11)

### Build commands

```powershell
# Quick release build -> outputs dist\AutorunGuard.exe
./scripts/build.ps1
```

To build installers (`.msi` / NSIS `.exe`) or run in dev mode, install `tauri-cli` once:

```powershell
cargo install tauri-cli --version "^2"

# Development mode
cargo tauri dev

# Release executable + installers
cargo tauri build
```

When using `cargo tauri build`, outputs are written under `src-tauri\target\release\` (and installers under `src-tauri\target\release\bundle\`).

## Local data and uninstall

All data stays in one folder:

```text
%LOCALAPPDATA%\AutorunGuard\AutorunGuard\data\
├── whitelist.json     # Baseline, settings, and event log (up to 500 events)
└── quarantine\        # Quarantined Startup folder items (*.quarantined)
```

To uninstall AutorunGuard cleanly:

1. Disable **Start with Windows** inside AutorunGuard (if enabled).
2. Restore any disabled or quarantined items you still want to run at startup.
3. Quit AutorunGuard from the system tray.
4. Delete the executable (or uninstall the `.msi` / NSIS package if you used an installer).
5. Optionally delete `%LOCALAPPDATA%\AutorunGuard\AutorunGuard\data\`.

## FAQ

**Does AutorunGuard need Administrator rights?**
No for viewing entries or managing `HKCU` and current-user Startup folder items. Administrator rights are required only to modify `HKLM`, the All Users Startup folder, or Task Scheduler entries. Use the UAC relaunch button in the header whenever needed.

**How is this different from Task Manager or Sysinternals Autoruns?**
Task Manager only shows a subset of startup items and does not alert you when something new appears. Sysinternals Autoruns is an excellent one-time inspection tool, but it does not run in the background to block new entries or detect command/file hash tampering. AutorunGuard focuses on continuous whitelist enforcement for everyday startup locations.

**Does it connect to the internet?**
No. There is no telemetry, no remote content, and no external network calls.

**How do translations work?**
All text lives in flat JSON files under `locales/` compiled into the app. Complete translations are available in English and Russian; community template locales fall back explicitly to English for any untranslated key.

**Can I break Windows by disabling a system entry?**
Known system components are tagged with subtle hint badges, and nothing is hidden from you. If you disable something you need, you can restore it in one click (and if AutorunGuard itself is disabled, Task Manager or Windows Recovery can still re-enable standard services).

## Project structure

```text
autorun-guard/
├── src-tauri/   # Rust backend (scanner, enforcer, guard loop, storage, i18n, Win32 helpers)
├── ui/          # Vanilla HTML/CSS/JS interface (no build step)
├── locales/     # Translation dictionaries (en, ru + 6 community templates)
├── scripts/     # PowerShell build script (build.ps1)
└── .github/     # CI/release workflows and templates
```

## Contributing

Bug reports, pull requests, and translations are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT © [TyroMoshn](https://github.com/TyroMoshn). See [`LICENSE`](LICENSE).
