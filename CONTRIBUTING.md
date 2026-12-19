# Contributing to AutorunGuard

Thanks for helping improve AutorunGuard! Bug reports, small focused pull requests, and translations are all welcome.

## Prerequisites

- Windows 10 or Windows 11
- [Rust](https://rustup.rs/) with the MSVC toolchain
- Visual Studio C++ Build Tools (Desktop development with C++)
- Microsoft Edge WebView2 Runtime (preinstalled on Windows 10/11)
- Optional: [Node.js](https://nodejs.org/) only if you want to run `node --check` on `ui/*.js` locally (not required to build or run the app)

## Running checks

Before opening a pull request, run:

```powershell
# Verify Rust backend compiles
cargo check --manifest-path src-tauri/Cargo.toml
cargo build --manifest-path src-tauri/Cargo.toml

# Validate UI scripts (optional, if Node.js is installed)
node --check ui/i18n.js ui/app.js

# Build standalone release executable (outputs dist\AutorunGuard.exe)
./scripts/build.ps1
```

## Adding or updating translations

All user-facing text lives in flat JSON dictionaries inside [`locales/`](locales/). `locales/en.json` is the source of truth.

See [`locales/README.md`](locales/README.md) for the schema, placeholder rules, and steps to complete an existing locale or register a new language.

## Reporting bugs and proposing features

Check existing issues first. When opening a new issue, use the templates under `.github/` if available and include:

- Windows version (10 / 11 and build number)
- AutorunGuard version
- Whether the app was running elevated (Administrator) or standard user
- Exact steps to reproduce and any relevant event log message

## Code guidelines

- Keep changes focused and minimal; avoid unrelated refactoring.
- Do not add remote scripts, external network requests, or telemetry.
- Keep user-facing strings in `locales/*.json` instead of hardcoding UI text in Rust or JS.
- Do not add silent fallback paths that hide errors — surface structured `AppError` / `GuardEvent` entries instead.

## Pull request checklist

- [ ] `cargo check` and `cargo build` pass on Windows
- [ ] Modified JS files pass syntax check (`node --check ui/i18n.js ui/app.js`) if touched
- [ ] Any new UI text is added to `locales/en.json` (and `locales/ru.json` if possible)
- [ ] Relevant docs (`README.md`, `README.ru.md`, `CHANGELOG.md`) are updated if behavior changed
- [ ] No local data files, build artifacts, or secrets are committed
