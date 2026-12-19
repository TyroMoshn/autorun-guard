use crate::models::{ScannedEntry, SourceKind};

/// Scans all supported Windows 10 autostart locations.
/// When `include_scheduled_tasks` is false, skips the slower Task Scheduler query
/// (useful for fast 2-second Registry + Startup Folder polling ticks).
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
            },
            ScannedEntry {
                name: "Discord".to_string(),
                command: r#""C:\Users\User\AppData\Local\Discord\Update.exe" --processStart Discord.exe"#.to_string(),
                location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                source: SourceKind::RegistryHkcuRun,
                enabled_in_system: true,
            },
        ]
    }
}

#[cfg(windows)]
fn scan_registry_all(out: &mut Vec<ScannedEntry>) {
    use winreg::enums::*;
    use winreg::types::FromRegValue;
    use winreg::RegKey;

    let targets: &[(winreg::HKEY, &str, &str, SourceKind)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryHkcuRun,
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryHkcuRunOnce,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryHklmRun,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryHklmRunOnce,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            SourceKind::RegistryWow64Run,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            SourceKind::RegistryWow64RunOnce,
        ),
    ];

    for (hive, subkey, display_path, source_kind) in targets {
        let root = RegKey::predef(*hive);
        if let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) {
            for item in key.enum_values().flatten() {
                let (name, raw_val) = item;
                if name.trim().is_empty() {
                    continue;
                }
                let command = String::from_reg_value(&raw_val)
                    .unwrap_or_else(|_| format!("{:?}", raw_val.bytes));
                out.push(ScannedEntry {
                    name,
                    command,
                    location: (*display_path).to_string(),
                    source: source_kind.clone(),
                    enabled_in_system: true,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_startup_folders(out: &mut Vec<ScannedEntry>) {
    use std::path::PathBuf;

    let mut folders: Vec<(PathBuf, SourceKind)> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        folders.push((
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            SourceKind::StartupFolderUser,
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
        ));
    }

    for (folder, source_kind) in folders {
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
                out.push(ScannedEntry {
                    name: file_name,
                    command: path.to_string_lossy().to_string(),
                    location: path.to_string_lossy().to_string(),
                    source: source_kind.clone(),
                    enabled_in_system: true,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_scheduled_tasks(out: &mut Vec<ScannedEntry>) {
    use crate::win_utils::CREATE_NO_WINDOW;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    // Query tasks that trigger at Logon or System Startup.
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

    let output = Command::new("powershell.exe")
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
        });
    }
}
