## Summary

Describe what changed and why.

## Related issue

Closes #

## Checklist

- [ ] Changes are minimal and focused on the task
- [ ] `cargo check --manifest-path src-tauri/Cargo.toml` passes (and `cargo build --release` if release/build behavior changed)
- [ ] `node --check ui/i18n.js` and `node --check ui/app.js` pass (if UI files changed)
- [ ] `locales/en.json` and `locales/ru.json` have matching keys and `{param}` placeholders (if strings changed)
- [ ] No secrets, logs, or compiled binaries are committed
