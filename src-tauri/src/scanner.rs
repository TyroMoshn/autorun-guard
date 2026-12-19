use crate::models::{ScannedEntry, SourceKind};

pub struct ScanResult {
    pub entries: Vec<ScannedEntry>,
    pub tasks_scanned: bool,
}

/// Scans all supported Windows 10/11 autostart locations.
/// When `include_scheduled_tasks` is false, skips Task Scheduler enumeration
/// (used for fast event-driven Registry + Startup Folder scans).
pub fn scan_all(include_scheduled_tasks: bool) -> ScanResult {
    #[cfg(windows)]
    {
        let mut results = Vec::new();
        scan_registry_all(&mut results);
        scan_startup_folders(&mut results);
        let mut tasks_scanned = false;
        if include_scheduled_tasks {
            if let Some(tasks) = crate::tasks_com::scan_scheduled_tasks() {
                results.extend(tasks);
                tasks_scanned = true;
            }
        }
        ScanResult {
            entries: results,
            tasks_scanned,
        }
    }

    #[cfg(not(windows))]
    {
        ScanResult {
            entries: vec![
                ScannedEntry {
                    name: "SecurityHealth".to_string(),
                    command: r"%windir%\system32\SecurityHealthSystray.exe".to_string(),
                    location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                    source: SourceKind::RegistryHklmRun,
                    enabled_in_system: true,
                    reg_value_type: Some("REG_EXPAND_SZ".to_string()),
                    content_hash: None,
                },
                ScannedEntry {
                    name: "Discord".to_string(),
                    command: r#""C:\Users\User\AppData\Local\Discord\Update.exe" --processStart Discord.exe"#
                        .to_string(),
                    location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                    source: SourceKind::RegistryHkcuRun,
                    enabled_in_system: true,
                    reg_value_type: Some("REG_SZ".to_string()),
                    content_hash: None,
                },
            ],
            tasks_scanned: include_scheduled_tasks,
        }
    }
}

/// Reads Windows Task Manager's `StartupApproved` map for a given hive and subkey.
/// Returns a lowercase name -> is_disabled set (odd first byte means disabled in Task Manager).
#[cfg(windows)]
fn read_startup_approved_disabled(
    hive: winreg::HKEY,
    approved_subkey: &str,
) -> std::collections::HashSet<String> {
    use std::collections::HashSet;
    use winreg::enums::*;
    use winreg::RegKey;

    let mut disabled = HashSet::new();
    let root = RegKey::predef(hive);
    if let Ok(key) = root.open_subkey_with_flags(approved_subkey, KEY_READ) {
        for (name, raw) in key.enum_values().flatten() {
            if let Some(&first_byte) = raw.bytes.first() {
                // In Explorer\StartupApproved: 0x02/0x06 = enabled, 0x03/0x07 (odd) = disabled.
                if (first_byte & 1) == 1 {
                    disabled.insert(name.to_lowercase());
                }
            }
        }
    }
    disabled
}

#[cfg(windows)]
fn scan_registry_all(out: &mut Vec<ScannedEntry>) {
    use winreg::enums::*;
    use winreg::types::FromRegValue;
    use winreg::RegKey;

    let targets: &[(winreg::HKEY, &str, &str, SourceKind, Option<&str>)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryHkcuRun,
            Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryHkcuRunOnce,
            None,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryHklmRun,
            Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryHklmRunOnce,
            None,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryWow64Run,
            Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryWow64RunOnce,
            None,
        ),
    ];

    for (hive, subkey, display_path, source_kind, approved_subkey) in targets {
        let disabled_set = approved_subkey
            .map(|ak| read_startup_approved_disabled(*hive, ak))
            .unwrap_or_default();

        let root = RegKey::predef(*hive);
        if let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) {
            for item in key.enum_values().flatten() {
                let (name, raw_val) = item;
                if name.trim().is_empty() {
                    continue;
                }
                let reg_value_type = match raw_val.vtype {
                    RegType::REG_EXPAND_SZ => Some("REG_EXPAND_SZ".to_string()),
                    RegType::REG_SZ => Some("REG_SZ".to_string()),
                    _ => None,
                };
                let command = String::from_reg_value(&raw_val)
                    .unwrap_or_else(|_| format!("{:?}", raw_val.bytes));
                let enabled_in_system = !disabled_set.contains(&name.to_lowercase());

                out.push(ScannedEntry {
                    name,
                    command,
                    location: (*display_path).to_string(),
                    source: source_kind.clone(),
                    enabled_in_system,
                    reg_value_type,
                    content_hash: None,
                });
            }
        }
    }
}

/// Computes SHA-256 of a startup file with an in-memory `(len, modified)` cache
/// to avoid redundant disk reads on unchanged files.
#[cfg(windows)]
fn compute_file_sha256_cached(path: &std::path::Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::Read;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, SystemTime};

    type CacheMap = HashMap<PathBuf, (u64, SystemTime, String)>;
    static HASH_CACHE: OnceLock<Mutex<CacheMap>> = OnceLock::new();

    // Open the file first so metadata and hashed bytes always come from the same file handle.
    let mut file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    let len = meta.len();
    // Skip caching when mtime is missing, in the future, or within the last 2 seconds
    // (guards against coarse filesystem timestamp granularity and concurrent edits).
    let cacheable_mtime = meta.modified().ok().filter(|mtime| {
        SystemTime::now()
            .duration_since(*mtime)
            .map(|age| age >= Duration::from_secs(2))
            .unwrap_or(false)
    });

    let cache = HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(mtime) = cacheable_mtime {
        if let Ok(guard) = cache.lock() {
            if let Some((c_len, c_mtime, c_hash)) = guard.get(path) {
                if *c_len == len && *c_mtime == mtime {
                    return Some(c_hash.clone());
                }
            }
        }
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();

    if let Some(mtime) = cacheable_mtime {
        if let Ok(mut guard) = cache.lock() {
            // Cap cache growth in long-running sessions.
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(path.to_path_buf(), (len, mtime, hex.clone()));
        }
    }

    Some(hex)
}

#[cfg(windows)]
fn scan_startup_folders(out: &mut Vec<ScannedEntry>) {
    use std::path::PathBuf;
    use winreg::enums::*;

    let mut folders: Vec<(PathBuf, SourceKind, winreg::HKEY)> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        folders.push((
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            SourceKind::StartupFolderUser,
            HKEY_CURRENT_USER,
        ));
    }
    if let Ok(programdata) = std::env::var("ProgramData") {
        folders.push((
            PathBuf::from(programdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            SourceKind::StartupFolderAllUsers,
            HKEY_LOCAL_MACHINE,
        ));
    }

    for (folder, source_kind, hive) in folders {
        let disabled_set = read_startup_approved_disabled(
            hive,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        );

        if let Ok(read_dir) = std::fs::read_dir(&folder) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let file_name = entry.file_name().to_string_lossy().to_string();
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled_in_system = !disabled_set.contains(&file_name.to_lowercase());
                let content_hash = compute_file_sha256_cached(&path);

                out.push(ScannedEntry {
                    name: file_name,
                    command: path.to_string_lossy().to_string(),
                    location: path.to_string_lossy().to_string(),
                    source: source_kind.clone(),
                    enabled_in_system,
                    reg_value_type: None,
                    content_hash,
                });
            }
        }
    }
}
