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
