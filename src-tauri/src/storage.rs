use crate::models::{AppStateData, GuardEvent};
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
                let mut fresh = AppStateData::default();
                fresh.push_event(GuardEvent::new(
                    "error",
                    "Ошибка чтения whitelist.json",
                    "Хранилище",
                    format!("Не удалось прочитать файл базы: {err}"),
                ));
                return fresh;
            }
        };

        match serde_json::from_str::<AppStateData>(&content) {
            Ok(mut state) => {
                // Backfill computed fields for entries migrated from v0.1.0 whitelist.json
                for entry in &mut state.entries {
                    entry.can_restore_original = entry.source.supports_command_restore();
                    if entry.critical_badge.is_none() && entry.critical_hint.is_some() {
                        entry.critical_badge = Some("Системный компонент".to_string());
                    }
                }
                state
            }
            Err(err) => {
                let ts = Utc::now().timestamp();
                let backup_name = format!("whitelist.json.corrupted.{ts}");
                let backup_path = self.data_dir.join(&backup_name);
                let _ = fs::copy(&self.state_file, &backup_path);

                let mut fresh = AppStateData::default();
                fresh.push_event(GuardEvent::new(
                    "error",
                    "Повреждён whitelist.json — создан бэкап",
                    "Хранилище",
                    format!(
                        "Файл базы не удалось разобрать ({err}). Резервная копия сохранена как {backup_name}."
                    ),
                ));
                fresh
            }
        }
    }

    pub fn save(&self, state: &AppStateData) -> Result<(), String> {
        let _ = fs::create_dir_all(&self.data_dir);
        let serialized = serde_json::to_string_pretty(state)
            .map_err(|e| format!("Ошибка сериализации whitelist.json: {e}"))?;

        let tmp_path = self.data_dir.join("whitelist.json.tmp");
        fs::write(&tmp_path, serialized)
            .map_err(|e| format!("Ошибка записи временного файла: {e}"))?;

        win_utils::atomic_replace_file(&tmp_path, &self.state_file)
    }
}
