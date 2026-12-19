use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub code: String,
    pub message: String,
    pub params: BTreeMap<String, String>,
}

impl AppError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            params: BTreeMap::new(),
        }
    }

    pub fn with_params(
        code: impl Into<String>,
        message: impl Into<String>,
        params: BTreeMap<String, String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            params,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

pub fn params_map<const N: usize>(pairs: [(&str, String); N]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    map
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SourceKind {
    RegistryHkcuRun,
    RegistryHkcuRunOnce,
    RegistryHklmRun,
    RegistryHklmRunOnce,
    RegistryWow64Run,
    RegistryWow64RunOnce,
    StartupFolderUser,
    StartupFolderAllUsers,
    ScheduledTask,
}

impl SourceKind {
    /// Exact serialized serde name used as the i18n key suffix (`source.<key>`).
    pub fn key(&self) -> &'static str {
        match self {
            SourceKind::RegistryHkcuRun => "RegistryHkcuRun",
            SourceKind::RegistryHkcuRunOnce => "RegistryHkcuRunOnce",
            SourceKind::RegistryHklmRun => "RegistryHklmRun",
            SourceKind::RegistryHklmRunOnce => "RegistryHklmRunOnce",
            SourceKind::RegistryWow64Run => "RegistryWow64Run",
            SourceKind::RegistryWow64RunOnce => "RegistryWow64RunOnce",
            SourceKind::StartupFolderUser => "StartupFolderUser",
            SourceKind::StartupFolderAllUsers => "StartupFolderAllUsers",
            SourceKind::ScheduledTask => "ScheduledTask",
        }
    }

    /// English fallback label for readability in persisted whitelist.json.
    pub fn label(&self) -> &'static str {
        match self {
            SourceKind::RegistryHkcuRun => "Registry HKCU\\Run",
            SourceKind::RegistryHkcuRunOnce => "Registry HKCU\\RunOnce",
            SourceKind::RegistryHklmRun => "Registry HKLM\\Run",
            SourceKind::RegistryHklmRunOnce => "Registry HKLM\\RunOnce",
            SourceKind::RegistryWow64Run => "Registry WOW64\\Run",
            SourceKind::RegistryWow64RunOnce => "Registry WOW64\\RunOnce",
            SourceKind::StartupFolderUser => "Startup Folder (Current User)",
            SourceKind::StartupFolderAllUsers => "Startup Folder (All Users)",
            SourceKind::ScheduledTask => "Task Scheduler",
        }
    }

    pub fn requires_admin(&self) -> bool {
        matches!(
            self,
            SourceKind::RegistryHklmRun
                | SourceKind::RegistryHklmRunOnce
                | SourceKind::RegistryWow64Run
                | SourceKind::RegistryWow64RunOnce
                | SourceKind::StartupFolderAllUsers
                | SourceKind::ScheduledTask
        )
    }

    pub fn category(&self) -> &'static str {
        match self {
            SourceKind::RegistryHkcuRun | SourceKind::RegistryHkcuRunOnce => "hkcu",
            SourceKind::RegistryHklmRun
            | SourceKind::RegistryHklmRunOnce
            | SourceKind::RegistryWow64Run
            | SourceKind::RegistryWow64RunOnce => "hklm",
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => "folder",
            SourceKind::ScheduledTask => "task",
        }
    }

    /// Only registry entries store their full executable value in whitelist.json
    /// and can be faithfully rolled back to `original_command` after tampering.
    pub fn supports_command_restore(&self) -> bool {
        matches!(
            self,
            SourceKind::RegistryHkcuRun
                | SourceKind::RegistryHkcuRunOnce
                | SourceKind::RegistryHklmRun
                | SourceKind::RegistryHklmRunOnce
                | SourceKind::RegistryWow64Run
                | SourceKind::RegistryWow64RunOnce
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriticalKey {
    SecurityHealth,
    Ctfmon,
    WindowsDefender,
    AudioDriver,
    SelfEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryStatus {
    /// Approved in whitelist and permitted to start with Windows.
    Allowed,
    /// Disabled by the user; kept in backup/quarantine for 1-click restore.
    Disabled,
    /// New or re-appearing unauthorized entry automatically blocked/quarantined.
    Blocked,
    /// Detected while auto-block is off or when quarantine failed (e.g. needs admin).
    Pending,
    /// Whitelisted entry whose target command or file hash was modified externally.
    Tampered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub original_command: Option<String>,
    pub location: String,
    pub source: SourceKind,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub source_category: String,
    #[serde(default)]
    pub requires_admin: bool,
    pub status: EntryStatus,
    pub present_in_system: bool,
    pub quarantine_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_key: Option<CriticalKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_badge: Option<String>,
    #[serde(default)]
    pub reg_value_type: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub original_content_hash: Option<String>,
    #[serde(default)]
    pub can_restore_original: bool,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone)]
pub struct ScannedEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub source: SourceKind,
    /// Indicates whether the entry is currently enabled in Windows
    /// (accounts for Scheduled Task state and Explorer\StartupApproved).
    pub enabled_in_system: bool,
    /// Original registry value type ("REG_SZ" / "REG_EXPAND_SZ") when applicable.
    pub reg_value_type: Option<String>,
    /// SHA-256 hex digest of the file contents for Startup Folder items.
    pub content_hash: Option<String>,
}

impl ScannedEntry {
    pub fn compute_id(&self) -> String {
        compute_entry_id(&self.source, &self.location, &self.name)
    }
}

pub fn compute_entry_id(source: &SourceKind, location: &str, name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "{:?}|{}|{}",
        source,
        location.to_lowercase(),
        name.to_lowercase()
    ));
    let digest = hasher.finalize();
    digest.iter().take(12).map(|b| format!("{:02x}", b)).collect()
}

/// Language-independent classifier for well-known system/security startup components.
pub fn detect_critical_key(name: &str, command: &str) -> Option<CriticalKey> {
    let n = name.to_lowercase();
    let c = command.to_lowercase();

    if n.contains("securityhealth") || c.contains("securityhealthsystray.exe") {
        return Some(CriticalKey::SecurityHealth);
    }
    if n.contains("ctfmon") || c.contains("ctfmon.exe") {
        return Some(CriticalKey::Ctfmon);
    }
    if c.contains("windefend") || c.contains("msmpeng") {
        return Some(CriticalKey::WindowsDefender);
    }
    if c.contains("\\windows\\system32\\")
        && (n.contains("audio") || c.contains("rtkaud") || c.contains("realtek"))
    {
        return Some(CriticalKey::AudioDriver);
    }
    if n.contains("autorunguard") || c.contains("autorun-guard") || c.contains("autorunguard") {
        return Some(CriticalKey::SelfEntry);
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEvent {
    pub timestamp: String,
    pub level: String,
    pub action: String,
    pub entry_name: String,
    pub details: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

impl GuardEvent {
    pub fn structured(
        level: &str,
        kind: &str,
        action: impl Into<String>,
        entry_name: impl Into<String>,
        entry_name_key: Option<&str>,
        details: impl Into<String>,
        params: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self {
            timestamp: Utc::now().to_rfc3339(),
            level: level.to_string(),
            action: action.into(),
            entry_name: entry_name.into(),
            details: details.into(),
            kind: Some(kind.to_string()),
            entry_name_key: entry_name_key.map(|s| s.to_string()),
            params,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardSettings {
    pub guard_enabled: bool,
    pub auto_block_new: bool,
    pub poll_interval_secs: u64,
    pub scan_scheduled_tasks: bool,
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub theme: Option<String>,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            guard_enabled: true,
            auto_block_new: true,
            poll_interval_secs: 5,
            scan_scheduled_tasks: true,
            minimize_to_tray: true,
            language: None,
            theme: Some("system".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppStateData {
    pub initialized: bool,
    pub settings: GuardSettings,
    pub entries: Vec<StartupEntry>,
    pub events: Vec<GuardEvent>,
}

impl AppStateData {
    pub fn push_event(&mut self, event: GuardEvent) {
        self.events.insert(0, event);
        if self.events.len() > 500 {
            self.events.truncate(500);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiStats {
    pub total: usize,
    pub allowed: usize,
    pub disabled: usize,
    pub blocked: usize,
    pub pending: usize,
    pub tampered: usize,
    pub missing_allowed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiSnapshot {
    pub is_admin: bool,
    pub self_autostart: bool,
    pub initialized: bool,
    pub data_dir: String,
    pub active_locale: String,
    pub settings: GuardSettings,
    pub entries: Vec<StartupEntry>,
    pub events: Vec<GuardEvent>,
    pub stats: UiStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardAlertPayload {
    pub title: String,
    pub message: String,
    pub level: String,
    pub entry_id: String,
}
