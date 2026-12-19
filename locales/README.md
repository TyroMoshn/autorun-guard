# Localization Guide

All user-facing text in AutorunGuard (UI, tray menu, alerts, errors, and structured event log entries) lives in flat JSON dictionaries inside `locales/`.

`locales/en.json` is the **source of truth** for all keys and placeholders.

## Directory Layout

Each locale file is named `<code>.json` (BCP 47 code) and follows this schema:

```json
{
  "_meta": {
    "code": "en",
    "name": "English",
    "nativeName": "English",
    "direction": "ltr",
    "status": "complete"
  },
  "messages": {
    "flat.dot.key": "Text with {param}"
  }
}
```

### Supported Languages

| File | Code | Language | Native Name | Direction | Status |
| --- | --- | --- | --- | --- | --- |
| `en.json` | `en` | English | English | `ltr` | `complete` |
| `ru.json` | `ru` | Russian | Русский | `ltr` | `complete` |
| `de.json` | `de` | German | Deutsch | `ltr` | `incomplete` |
| `es.json` | `es` | Spanish | Español | `ltr` | `incomplete` |
| `fr.json` | `fr` | French | Français | `ltr` | `incomplete` |
| `zh-CN.json` | `zh-CN` | Chinese (Simplified) | 简体中文 | `ltr` | `incomplete` |
| `ja.json` | `ja` | Japanese | 日本語 | `ltr` | `incomplete` |
| `pt-BR.json` | `pt-BR` | Portuguese (Brazil) | Português (Brasil) | `ltr` | `incomplete` |

Completeness percentage is computed dynamically from how many keys in `en.json` have a non-empty translation in the target locale file.

## Completing an Existing Locale

1. Open `locales/<code>.json` and `locales/en.json` side by side.
2. Copy keys from `en.json` into `messages` and translate their values.
   - Partial translations are welcome! You do not need to translate every key in one pull request.
   - Do not include empty strings (`""`) for untranslated keys; simply omit them.
3. Once every key in `en.json` is translated, update `"status": "complete"` in `_meta`.
4. Validate that the file is valid UTF-8 JSON with no trailing commas.

## Adding a New Language

1. Create `locales/<code>.json` using the schema above (`code`, `name`, `nativeName`, `direction`, `status`).
   - Use `"direction": "rtl"` for right-to-left languages (e.g., Arabic, Hebrew).
2. Translate keys from `en.json` into `messages`.
3. Register the new locale in `src-tauri/src/i18n.rs` so it is compiled/discovered and exposed to the backend and UI.
4. Update the Supported Languages table in this file.

## Placeholders and Count Phrasing

- Keep placeholder tokens **exact and untranslated** (e.g., `{name}`, `{count}`, `{error}`, `{source}`, `{command}`, `{location}`, `{old}`, `{new}`, `{backup}`, `{subkey}`, `{detail}`, `{path}`, `{task}`, `{hint}`, `{language}`, `{percent}`).
- AutorunGuard intentionally does **not** use pluralization logic. Write count messages in neutral form, for example:
  - `"Entries requiring review or in quarantine: {count}"`
  - `"Stale entries removed: {count}"`
  - `"Clean up missing ({count})"`

## Fallback Rule

- Missing keys (or empty strings) explicitly fall back to `en.json` in both the Rust backend and the frontend (`ui/i18n.js`).
- If a key is missing from `en.json` as well, the raw key string is rendered visibly so missing keys are easy to spot during development.
