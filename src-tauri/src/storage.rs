use crate::models::AppStateData;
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

    pub fn load(&self) -> AppStateData {
        match fs::read_to_string(&self.state_file) {
            Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
            Err(_) => AppStateData::default(),
        }
    }

    pub fn save(&self, state: &AppStateData) -> Result<(), String> {
        let _ = fs::create_dir_all(&self.data_dir);
        let serialized = serde_json::to_string_pretty(state)
            .map_err(|e| format!("Ошибка сериализации whitelist.json: {e}"))?;

        let tmp_path = self.data_dir.join("whitelist.json.tmp");
        fs::write(&tmp_path, serialized)
            .map_err(|e| format!("Ошибка записи временного файла: {e}"))?;

        // Atomic-ish replace on Windows: remove destination if rename fails due to existing file.
        if fs::rename(&tmp_path, &self.state_file).is_err() {
            let _ = fs::remove_file(&self.state_file);
            fs::rename(&tmp_path, &self.state_file)
                .map_err(|e| format!("Ошибка сохранения whitelist.json: {e}"))?;
        }
        Ok(())
    }
}
