use crate::models::{detect_critical_key, params_map, AppError, AppStateData, GuardEvent};
use crate::win_utils;
use chrono::Utc;
use directories::ProjectDirs;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct StoragePaths {
    pub data_dir: PathBuf,
    pub state_file: PathBuf,
    pub quarantine_dir: PathBuf,
}

impl StoragePaths {
    pub fn resolve() -> Self {
        let base = if let Some(proj) = ProjectDirs::from("com", "AutorunGuard", "AutorunGuard") {
            proj.data_local_dir().to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("autorun-guard-data")
        };

        let quarantine_dir = base.join("quarantine");
        let _ = fs::create_dir_all(&base);
        let _ = fs::create_dir_all(&quarantine_dir);

        Self {
            state_file: base.join("whitelist.json"),
            quarantine_dir,
            data_dir: base,
        }
    }

    /// Loads `whitelist.json`. If the file exists but cannot be parsed, preserves a timestamped
    /// backup instead of silently overwriting it on the next scan.
    pub fn load(&self) -> AppStateData {
        if !self.state_file.exists() {
            return AppStateData::default();
        }

        let content = match fs::read_to_string(&self.state_file) {
            Ok(c) => c,
            Err(err) => {
                let err_str = err.to_string();
                let mut fresh = AppStateData::default();
                fresh.push_event(GuardEvent::structured(
                    "error",
                    "storage_read_error",
                    "Failed to read whitelist.json",
                    "Storage",
                    Some("storage"),
                    format!("Could not read state file: {err_str}"),
                    Some(params_map([("error", err_str)])),
                ));
                return fresh;
            }
        };

        match serde_json::from_str::<AppStateData>(&content) {
            Ok(mut state) => {
                // Backfill computed fields for entries migrated from earlier whitelist.json versions.
                for entry in &mut state.entries {
                    entry.can_restore_original = entry.source.supports_command_restore();
                    entry.source_label = entry.source.label().to_string();
                    entry.critical_badge = None;
                    entry.critical_hint = None;
                    if entry.critical_key.is_none() {
                        entry.critical_key = detect_critical_key(&entry.name, &entry.command);
                    }
                }
                state
            }
            Err(err) => {
                let ts = Utc::now().timestamp();
                let backup_name = format!("whitelist.json.corrupted.{ts}");
                let backup_path = self.data_dir.join(&backup_name);
                let _ = fs::copy(&self.state_file, &backup_path);
                let err_str = err.to_string();

                let mut fresh = AppStateData::default();
                fresh.push_event(GuardEvent::structured(
                    "error",
                    "storage_corrupted_backup",
                    "Corrupted whitelist.json — backup created",
                    "Storage",
                    Some("storage"),
                    format!(
                        "Failed to parse state file ({err_str}). Backup saved as {backup_name}."
                    ),
                    Some(params_map([("error", err_str), ("backup", backup_name)])),
                ));
                fresh
            }
        }
    }

    pub fn save(&self, state: &AppStateData) -> Result<(), AppError> {
        let _ = fs::create_dir_all(&self.data_dir);
        let serialized = serde_json::to_string_pretty(state).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "storage_serialize_failed",
                format!("Failed to serialize whitelist.json: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let tmp_path = self.data_dir.join("whitelist.json.tmp");
        fs::write(&tmp_path, serialized).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "storage_write_failed",
                format!("Failed to write temporary file: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        win_utils::atomic_replace_file(&tmp_path, &self.state_file)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EntryStatus, GuardSettings, SourceKind, StartupEntry};

    fn temp_storage_paths(tag: &str) -> StoragePaths {
        let nonce = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "autorun-guard-storage-test-{tag}-{}-{nonce}",
            std::process::id()
        ));
        let quarantine_dir = dir.join("quarantine");
        fs::create_dir_all(&quarantine_dir).unwrap();
        StoragePaths {
            state_file: dir.join("whitelist.json"),
            quarantine_dir,
            data_dir: dir,
        }
    }

    #[test]
    fn load_missing_file_returns_default_state() {
        let paths = temp_storage_paths("missing");
        let state = paths.load();
        assert!(!state.initialized);
        assert!(state.entries.is_empty());
        assert!(state.events.is_empty());
        let _ = fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn load_corrupted_json_creates_backup_and_error_event() {
        let paths = temp_storage_paths("corrupt");
        fs::write(&paths.state_file, "{ invalid json !!!").unwrap();

        let state = paths.load();
        assert!(!state.initialized);
        assert_eq!(state.events.len(), 1);
        assert_eq!(
            state.events[0].kind.as_deref(),
            Some("storage_corrupted_backup")
        );

        let has_backup = fs::read_dir(&paths.data_dir)
            .unwrap()
            .flatten()
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("whitelist.json.corrupted.")
            });
        assert!(has_backup, "corrupted backup file must be created");
        let _ = fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn save_and_load_backfills_computed_fields() {
        let paths = temp_storage_paths("roundtrip");
        let state = AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![StartupEntry {
                id: "entry_1".to_string(),
                name: "SecurityHealth".to_string(),
                command: r"%windir%\system32\SecurityHealthSystray.exe".to_string(),
                original_command: None,
                location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                source: SourceKind::RegistryHklmRun,
                source_label: String::new(),
                source_category: String::new(),
                requires_admin: false,
                status: EntryStatus::Allowed,
                present_in_system: true,
                quarantine_path: None,
                critical_key: None,
                critical_hint: Some("legacy".to_string()),
                critical_badge: Some("legacy".to_string()),
                reg_value_type: Some("REG_EXPAND_SZ".to_string()),
                content_hash: None,
                original_content_hash: None,
                can_restore_original: false,
                first_seen: "2026-12-20T00:00:00Z".to_string(),
                last_seen: "2026-12-20T00:00:00Z".to_string(),
            }],
            events: Vec::new(),
        };

        paths.save(&state).unwrap();
        let loaded = paths.load();
        assert!(loaded.initialized);
        assert_eq!(loaded.entries.len(), 1);
        let entry = &loaded.entries[0];
        assert!(entry.can_restore_original);
        assert!(!entry.source_label.is_empty());
        assert!(entry.critical_key.is_some());
        assert!(entry.critical_badge.is_none());
        assert!(entry.critical_hint.is_none());
        let _ = fs::remove_dir_all(&paths.data_dir);
    }
}
