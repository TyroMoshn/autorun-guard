use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const DEFAULT_LOCALE: &str = "en";

const RAW_LOCALES: &[(&str, &str)] = &[
    ("en", include_str!("../../locales/en.json")),
    ("ru", include_str!("../../locales/ru.json")),
    ("de", include_str!("../../locales/de.json")),
    ("es", include_str!("../../locales/es.json")),
    ("fr", include_str!("../../locales/fr.json")),
    ("zh-CN", include_str!("../../locales/zh-CN.json")),
    ("ja", include_str!("../../locales/ja.json")),
    ("pt-BR", include_str!("../../locales/pt-BR.json")),
];

#[derive(Debug, Deserialize)]
struct LocaleMeta {
    code: String,
    name: String,
    #[serde(rename = "nativeName")]
    native_name: String,
    #[serde(default = "default_direction")]
    direction: String,
    #[serde(default)]
    #[allow(dead_code)]
    status: Option<String>,
}

fn default_direction() -> String {
    "ltr".to_string()
}

#[derive(Debug, Deserialize)]
struct RawLocaleFile {
    #[serde(rename = "_meta")]
    meta: LocaleMeta,
    #[serde(default)]
    messages: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct LoadedLocale {
    info: LocaleInfo,
    messages: BTreeMap<String, String>,
}

struct LocaleRegistry {
    order: Vec<String>,
    locales: BTreeMap<String, LoadedLocale>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocaleInfo {
    pub code: String,
    pub name: String,
    pub native_name: String,
    pub direction: String,
    pub total_keys: usize,
    pub translated_keys: usize,
    pub completeness: u8,
    pub is_complete: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocaleBundle {
    pub code: String,
    pub fallback_code: String,
    pub direction: String,
    pub messages: BTreeMap<String, String>,
    pub fallback_messages: BTreeMap<String, String>,
}

fn registry() -> &'static LocaleRegistry {
    static REGISTRY: OnceLock<LocaleRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut parsed: Vec<(String, RawLocaleFile)> = Vec::with_capacity(RAW_LOCALES.len());
        for (expected_code, raw_json) in RAW_LOCALES {
            let file: RawLocaleFile = serde_json::from_str(raw_json)
                .unwrap_or_else(|e| panic!("Invalid embedded locale JSON '{expected_code}': {e}"));
            parsed.push(((*expected_code).to_string(), file));
        }

        let reference_keys: BTreeSet<String> = parsed
            .iter()
            .find(|(code, _)| code == DEFAULT_LOCALE)
            .map(|(_, file)| {
                file.messages
                    .iter()
                    .filter(|(_, v)| !v.trim().is_empty())
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        let total_keys = reference_keys.len();

        let mut order = Vec::with_capacity(parsed.len());
        let mut locales = BTreeMap::new();

        for (expected_code, file) in parsed {
            let code = if file.meta.code.trim().is_empty() {
                expected_code
            } else {
                file.meta.code
            };
            let messages: BTreeMap<String, String> = file
                .messages
                .into_iter()
                .filter(|(_, v)| !v.trim().is_empty())
                .collect();

            let translated_keys = reference_keys
                .iter()
                .filter(|k| messages.contains_key(*k))
                .count();
            let completeness = (translated_keys * 100)
                .checked_div(total_keys)
                .map_or(100, |v| v.min(100) as u8);
            let is_complete = total_keys > 0 && translated_keys == total_keys;

            let info = LocaleInfo {
                code: code.clone(),
                name: file.meta.name,
                native_name: file.meta.native_name,
                direction: file.meta.direction,
                total_keys,
                translated_keys,
                completeness,
                is_complete,
            };

            order.push(code.clone());
            locales.insert(code, LoadedLocale { info, messages });
        }

        LocaleRegistry { order, locales }
    })
}

pub fn list_locales() -> Vec<LocaleInfo> {
    let reg = registry();
    reg.order
        .iter()
        .filter_map(|code| reg.locales.get(code).map(|l| l.info.clone()))
        .collect()
}

pub fn is_known_locale(code: &str) -> bool {
    registry().locales.contains_key(code)
}

pub fn is_locale_complete(code: &str) -> bool {
    registry()
        .locales
        .get(code)
        .map(|l| l.info.is_complete)
        .unwrap_or(false)
}

pub fn get_bundle(code: &str) -> LocaleBundle {
    let reg = registry();
    let fallback = reg
        .locales
        .get(DEFAULT_LOCALE)
        .expect("Default locale 'en' must be embedded");
    let active = reg.locales.get(code).unwrap_or(fallback);

    LocaleBundle {
        code: active.info.code.clone(),
        fallback_code: DEFAULT_LOCALE.to_string(),
        direction: active.info.direction.clone(),
        messages: active.messages.clone(),
        fallback_messages: fallback.messages.clone(),
    }
}

pub fn resolve_locale(preferred: Option<&str>) -> String {
    if let Some(code) = preferred {
        if is_known_locale(code) {
            return code.to_string();
        }
    }
    detect_system_locale()
}

#[cfg(windows)]
fn map_primary_lang_id(primary_lang: u16) -> &'static str {
    match primary_lang {
        0x19 => "ru",
        0x07 => "de",
        0x0A => "es",
        0x0C => "fr",
        0x04 => "zh-CN",
        0x11 => "ja",
        0x16 => "pt-BR",
        _ => DEFAULT_LOCALE,
    }
}

#[cfg(not(windows))]
fn map_env_lang(val: &str) -> &'static str {
    let lower = val.trim().to_lowercase();
    if lower.starts_with("ru") {
        "ru"
    } else if lower.starts_with("de") {
        "de"
    } else if lower.starts_with("es") {
        "es"
    } else if lower.starts_with("fr") {
        "fr"
    } else if lower.starts_with("zh") {
        "zh-CN"
    } else if lower.starts_with("ja") {
        "ja"
    } else if lower.starts_with("pt") {
        "pt-BR"
    } else {
        DEFAULT_LOCALE
    }
}

pub fn detect_system_locale() -> String {
    #[cfg(windows)]
    let candidate = {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        map_primary_lang_id(lang_id & 0x03FF)
    };

    #[cfg(not(windows))]
    let candidate = {
        let env_lang = std::env::var("LC_ALL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("LANG").ok());
        env_lang
            .as_deref()
            .map(map_env_lang)
            .unwrap_or(DEFAULT_LOCALE)
    };

    // Never auto-select incomplete stub locales.
    if is_locale_complete(candidate) {
        candidate.to_string()
    } else {
        DEFAULT_LOCALE.to_string()
    }
}

pub fn t(locale: &str, key: &str) -> String {
    let reg = registry();
    if let Some(active) = reg.locales.get(locale) {
        if let Some(val) = active.messages.get(key) {
            return val.clone();
        }
    }
    if locale != DEFAULT_LOCALE {
        if let Some(fallback) = reg.locales.get(DEFAULT_LOCALE) {
            if let Some(val) = fallback.messages.get(key) {
                return val.clone();
            }
        }
    }
    key.to_string()
}

pub fn t_fmt(locale: &str, key: &str, params: &[(&str, &str)]) -> String {
    let template = t(locale, key);
    if params.is_empty() || !template.contains('{') {
        return template;
    }

    let mut out = String::with_capacity(template.len());
    let mut rest = template.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let token = &after_open[..close];
            if let Some((_, value)) = params.iter().find(|(k, _)| *k == token) {
                out.push_str(value);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_locales_load_and_en_ru_are_complete() {
        let locales = list_locales();
        assert!(locales.len() >= 2);
        assert!(is_known_locale("en"));
        assert!(is_known_locale("ru"));
        assert!(is_locale_complete("en"));
        assert!(is_locale_complete("ru"));
        assert!(!is_known_locale("xx-INVALID"));
    }

    #[test]
    fn resolve_locale_honors_known_and_falls_back_for_unknown() {
        assert_eq!(resolve_locale(Some("ru")), "ru");
        assert_eq!(resolve_locale(Some("en")), "en");
        let fallback = resolve_locale(Some("nonexistent"));
        assert!(is_known_locale(&fallback));
    }

    #[test]
    fn t_fmt_replaces_known_tokens_and_preserves_unknown() {
        let formatted = t_fmt("en", "alert.new_blocked.body", &[("name", "TestApp"), ("source", "HKCU")]);
        assert!(formatted.contains("TestApp"));
        assert!(formatted.contains("HKCU"));

        // Unknown key returns key itself without panicking.
        assert_eq!(t("en", "missing.test.key"), "missing.test.key");
        assert_eq!(
            t_fmt("en", "missing.test.key", &[("x", "1")]),
            "missing.test.key"
        );
    }
}
