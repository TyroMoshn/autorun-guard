use crate::models::{ScannedEntry, SourceKind};

/// Scans all supported Windows 10/11 autostart locations.
/// When `include_scheduled_tasks` is false, skips the slower Task Scheduler query
/// (useful for fast Registry + Startup Folder polling ticks).
pub fn scan_all(include_scheduled_tasks: bool) -> Vec<ScannedEntry> {
    #[cfg(windows)]
    {
        let mut results = Vec::new();
        scan_registry_all(&mut results);
        scan_startup_folders(&mut results);
        if include_scheduled_tasks {
            scan_scheduled_tasks(&mut results);
        }
        results
    }

    #[cfg(not(windows))]
    {
        let _ = include_scheduled_tasks;
        vec![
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
        ]
    }
}

/// Reads Windows Task Manager's `StartupApproved` map for a given hive and subkey.
/// Returns a lowercase name -> is_disabled map (odd first byte means disabled in Task Manager).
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

#[cfg(windows)]
fn compute_file_sha256(path: &std::path::Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path).ok()?;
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
    Some(digest.iter().map(|b| format!("{:02x}", b)).collect())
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
                let content_hash = compute_file_sha256(&path);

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

#[cfg(windows)]
fn scan_scheduled_tasks(out: &mut Vec<ScannedEntry>) {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    // Query tasks that trigger at Logon or System Startup (both Exec and ComHandler actions).
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$tasks = Get-ScheduledTask | Where-Object {
    $_.TaskPath -notlike '\Microsoft\Windows\*' -and
    ($_.Triggers | Where-Object {
        $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' -or
        $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger'
    })
} | ForEach-Object {
    $cmds = @()
    foreach ($a in $_.Actions) {
        if ($a.Execute) {
            $cmds += ($a.Execute + ' ' + $a.Arguments).Trim()
        } elseif ($a.ClassId) {
            $cmds += ('COM:' + $a.ClassId)
        }
    }
    [PSCustomObject]@{
        TaskPath = $_.TaskPath
        TaskName = $_.TaskName
        State = $_.State.ToString()
        Command = ($cmds -join '; ')
    }
}
if ($tasks) {
    $tasks | ConvertTo-Json -Compress
}
"#;

    let ps_exe = system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let Ok(output) = output else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() {
        return;
    }

    let parsed: serde_json::Value = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(_) => return,
    };

    let items: Vec<&serde_json::Value> = match &parsed {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&parsed],
        _ => Vec::new(),
    };

    for item in items {
        let task_path = item
            .get("TaskPath")
            .and_then(|v| v.as_str())
            .unwrap_or("\\");
        let task_name = item
            .get("TaskName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if task_name.is_empty() {
            continue;
        }
        let state = item
            .get("State")
            .and_then(|v| v.as_str())
            .unwrap_or("Ready");
        let command = item
            .get("Command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let full_task_name = format!("{}{}", task_path, task_name);
        let enabled = !state.eq_ignore_ascii_case("Disabled");

        out.push(ScannedEntry {
            name: task_name.to_string(),
            command,
            location: full_task_name,
            source: SourceKind::ScheduledTask,
            enabled_in_system: enabled,
            reg_value_type: None,
            content_hash: None,
        });
    }
}
