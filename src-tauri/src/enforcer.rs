use crate::models::{ScannedEntry, SourceKind, StartupEntry};
use std::path::Path;

pub const SELF_AUTORUN_NAME: &str = "AutorunGuard";
pub const SELF_TASK_LOCATION: &str = r"\AutorunGuard";

/// Disables or quarantines a startup entry in Windows so it cannot run at next boot/logon.
/// Returns `Ok(Some(quarantine_path))` when a startup folder file was moved to quarantine.
pub fn disable_or_quarantine(
    entry: &StartupEntry,
    quarantine_dir: &Path,
) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        match entry.source {
            SourceKind::RegistryHkcuRun
            | SourceKind::RegistryHkcuRunOnce
            | SourceKind::RegistryHklmRun
            | SourceKind::RegistryHklmRunOnce
            | SourceKind::RegistryWow64Run
            | SourceKind::RegistryWow64RunOnce => {
                delete_registry_value(&entry.source, &entry.name)?;
                Ok(None)
            }
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => {
                let qpath = quarantine_startup_file(entry, quarantine_dir)?;
                Ok(Some(qpath))
            }
            SourceKind::ScheduledTask => {
                set_scheduled_task_enabled(&entry.location, false)?;
                Ok(None)
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (entry, quarantine_dir);
        Ok(None)
    }
}

/// Permanently deletes an entry from Windows (registry value, startup file + quarantine artifact,
/// or Scheduled Task via `schtasks /Delete`).
pub fn delete_permanently(entry: &StartupEntry) -> Result<(), String> {
    #[cfg(windows)]
    {
        match entry.source {
            SourceKind::RegistryHkcuRun
            | SourceKind::RegistryHkcuRunOnce
            | SourceKind::RegistryHklmRun
            | SourceKind::RegistryHklmRunOnce
            | SourceKind::RegistryWow64Run
            | SourceKind::RegistryWow64RunOnce => {
                delete_registry_value(&entry.source, &entry.name)?;
            }
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => {
                let active_path = Path::new(&entry.location);
                if active_path.exists() {
                    std::fs::remove_file(active_path).map_err(|e| {
                        format!("Не удалось удалить файл автозагрузки (нужны права админа?): {e}")
                    })?;
                }
                delete_quarantined_artifact(entry)?;
            }
            SourceKind::ScheduledTask => {
                delete_scheduled_task(&entry.location)?;
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        delete_quarantined_artifact(entry)
    }
}

/// Restores or re-enables a startup entry in Windows.
pub fn enable_or_restore(entry: &StartupEntry) -> Result<(), String> {
    #[cfg(windows)]
    {
        match entry.source {
            SourceKind::RegistryHkcuRun
            | SourceKind::RegistryHkcuRunOnce
            | SourceKind::RegistryHklmRun
            | SourceKind::RegistryHklmRunOnce
            | SourceKind::RegistryWow64Run
            | SourceKind::RegistryWow64RunOnce => write_registry_value(
                &entry.source,
                &entry.name,
                &entry.command,
                entry.reg_value_type.as_deref(),
            ),
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => {
                restore_startup_file(entry)
            }
            SourceKind::ScheduledTask => set_scheduled_task_enabled(&entry.location, true),
        }
    }

    #[cfg(not(windows))]
    {
        let _ = entry;
        Ok(())
    }
}

/// Removes a quarantined startup folder file from disk if it exists.
pub fn delete_quarantined_artifact(entry: &StartupEntry) -> Result<(), String> {
    if let Some(qpath) = &entry.quarantine_path {
        let p = Path::new(qpath);
        if p.exists() {
            std::fs::remove_file(p)
                .map_err(|e| format!("Не удалось удалить файл из карантина: {e}"))?;
        }
    }
    Ok(())
}

/// Checks whether AutorunGuard itself is registered in HKCU\...\Run.
pub fn is_self_hkcu_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_READ)
        {
            return key.get_value::<String, _>(SELF_AUTORUN_NAME).is_ok();
        }
        false
    }

    #[cfg(not(windows))]
    {
        false
    }
}

/// Adds or removes AutorunGuard autostart.
/// When running as Administrator and enabling, creates a HighestAvailable logon task
/// in Task Scheduler so AutorunGuard restarts elevated without a UAC prompt.
/// Otherwise falls back to `HKCU\...\Run`.
pub fn set_self_autostart(enable: bool) -> Result<Option<ScannedEntry>, String> {
    #[cfg(windows)]
    {
        if enable {
            let exe = crate::win_utils::current_exe_string()
                .ok_or_else(|| "Не удалось определить путь к AutorunGuard.exe".to_string())?;
            let command = format!("\"{}\" --minimized", exe);

            if crate::win_utils::is_elevated() {
                create_elevated_self_task(&command)?;
                // Remove any legacy HKCU\Run entry to avoid double launch.
                let _ = delete_registry_value(&SourceKind::RegistryHkcuRun, SELF_AUTORUN_NAME);
                Ok(Some(ScannedEntry {
                    name: SELF_AUTORUN_NAME.to_string(),
                    command,
                    location: SELF_TASK_LOCATION.to_string(),
                    source: SourceKind::ScheduledTask,
                    enabled_in_system: true,
                    reg_value_type: None,
                    content_hash: None,
                }))
            } else {
                write_registry_value(
                    &SourceKind::RegistryHkcuRun,
                    SELF_AUTORUN_NAME,
                    &command,
                    Some("REG_SZ"),
                )?;
                Ok(Some(ScannedEntry {
                    name: SELF_AUTORUN_NAME.to_string(),
                    command,
                    location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                    source: SourceKind::RegistryHkcuRun,
                    enabled_in_system: true,
                    reg_value_type: Some("REG_SZ".to_string()),
                    content_hash: None,
                }))
            }
        } else {
            let _ = delete_registry_value(&SourceKind::RegistryHkcuRun, SELF_AUTORUN_NAME);
            if crate::win_utils::is_elevated() {
                let _ = delete_scheduled_task(SELF_TASK_LOCATION);
            }
            Ok(None)
        }
    }

    #[cfg(not(windows))]
    {
        let _ = enable;
        Ok(None)
    }
}

#[cfg(windows)]
fn registry_target(source: &SourceKind) -> Result<(winreg::HKEY, &'static str), String> {
    use winreg::enums::*;
    match source {
        SourceKind::RegistryHkcuRun => Ok((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        )),
        SourceKind::RegistryHkcuRunOnce => Ok((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        )),
        SourceKind::RegistryHklmRun => Ok((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        )),
        SourceKind::RegistryHklmRunOnce => Ok((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        )),
        SourceKind::RegistryWow64Run => Ok((
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        )),
        SourceKind::RegistryWow64RunOnce => Ok((
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        )),
        _ => Err("Неверный тип источника для операции с реестром".to_string()),
    }
}

#[cfg(windows)]
fn delete_registry_value(source: &SourceKind, value_name: &str) -> Result<(), String> {
    use std::io::ErrorKind;
    use winreg::enums::*;
    use winreg::RegKey;

    let (hive, subkey) = registry_target(source)?;
    let root = RegKey::predef(hive);
    let key = match root.open_subkey_with_flags(subkey, KEY_SET_VALUE) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "Нет доступа к ветке реестра {} (запустите от имени администратора): {}",
                subkey, e
            ));
        }
    };

    match key.delete_value(value_name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Не удалось удалить значение '{}': {}", value_name, e)),
    }
}

#[cfg(windows)]
fn write_registry_value(
    source: &SourceKind,
    value_name: &str,
    command: &str,
    reg_value_type: Option<&str>,
) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winreg::enums::RegType;
    use winreg::{RegKey, RegValue};

    let (hive, subkey) = registry_target(source)?;
    let root = RegKey::predef(hive);
    let (key, _) = root.create_subkey(subkey).map_err(|e| {
        format!(
            "Нет доступа для записи в реестр {} (запустите от имени администратора): {}",
            subkey, e
        )
    })?;

    if reg_value_type == Some("REG_EXPAND_SZ") {
        let wide: Vec<u16> = OsStr::new(command)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut bytes = Vec::with_capacity(wide.len() * 2);
        for unit in wide {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let raw = RegValue {
            bytes,
            vtype: RegType::REG_EXPAND_SZ,
        };
        key.set_raw_value(value_name, &raw)
            .map_err(|e| format!("Не удалось записать REG_EXPAND_SZ '{}': {}", value_name, e))
    } else {
        key.set_value(value_name, &command)
            .map_err(|e| format!("Не удалось записать значение '{}': {}", value_name, e))
    }
}

#[cfg(windows)]
fn quarantine_startup_file(entry: &StartupEntry, quarantine_dir: &Path) -> Result<String, String> {
    let src = Path::new(&entry.location);
    if !src.exists() {
        if let Some(existing_q) = &entry.quarantine_path {
            if Path::new(existing_q).exists() {
                return Ok(existing_q.clone());
            }
        }
        return Err(format!("Файл автозагрузки не найден: {}", entry.location));
    }

    let _ = std::fs::create_dir_all(quarantine_dir);
    let safe_name = entry
        .name
        .replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_");
    // Append `.quarantined` so accidentally double-clicking in Explorer won't execute it.
    let dest = quarantine_dir.join(format!("{}_{}.quarantined", entry.id, safe_name));

    if std::fs::rename(src, &dest).is_err() {
        std::fs::copy(src, &dest)
            .map_err(|e| format!("Не удалось скопировать файл в карантин: {e}"))?;
        std::fs::remove_file(src)
            .map_err(|e| format!("Не удалось удалить исходный файл (нужны права админа?): {e}"))?;
    }

    Ok(dest.to_string_lossy().to_string())
}

#[cfg(windows)]
fn restore_startup_file(entry: &StartupEntry) -> Result<(), String> {
    let dest = Path::new(&entry.location);
    if dest.exists() {
        return Ok(());
    }
    let Some(qpath) = &entry.quarantine_path else {
        return Err("Файл отсутствует в карантине — восстановление невозможно".to_string());
    };
    let src = Path::new(qpath);
    if !src.exists() {
        return Err(format!("Файл карантина не найден: {}", qpath));
    }
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(src, dest).is_err() {
        std::fs::copy(src, dest)
            .map_err(|e| format!("Не удалось восстановить файл из карантина: {e}"))?;
        let _ = std::fs::remove_file(src);
    }
    Ok(())
}

#[cfg(windows)]
fn validate_task_name(task_full_name: &str) -> Result<(), String> {
    let trimmed = task_full_name.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(format!("Некорректное имя задачи планировщика: '{}'", task_full_name));
    }
    Ok(())
}

#[cfg(windows)]
fn set_scheduled_task_enabled(task_full_name: &str, enable: bool) -> Result<(), String> {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    validate_task_name(task_full_name)?;

    let flag = if enable { "/ENABLE" } else { "/DISABLE" };
    let output = Command::new(system32_exe("schtasks.exe"))
        .args(["/Change", "/TN", task_full_name, flag])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось запустить schtasks.exe: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "Ошибка schtasks для '{}' (могут требоваться права администратора): {}",
            task_full_name, detail
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn delete_scheduled_task(task_full_name: &str) -> Result<(), String> {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    validate_task_name(task_full_name)?;

    let output = Command::new(system32_exe("schtasks.exe"))
        .args(["/Delete", "/TN", task_full_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось запустить schtasks.exe: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        // If task is already gone, treat deletion as idempotent success.
        let lower = detail.to_lowercase();
        if lower.contains("cannot find") || lower.contains("не удается найти") || lower.contains("не удаётся найти") {
            return Ok(());
        }
        return Err(format!(
            "Не удалось удалить задачу '{}' (могут требоваться права администратора): {}",
            task_full_name, detail
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn create_elevated_self_task(command: &str) -> Result<(), String> {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let output = Command::new(system32_exe("schtasks.exe"))
        .args([
            "/Create",
            "/TN",
            SELF_TASK_LOCATION,
            "/TR",
            command,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось запустить schtasks.exe: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "Не удалось создать задачу автозапуска AutorunGuard: {}",
            detail
        ));
    }
    Ok(())
}
