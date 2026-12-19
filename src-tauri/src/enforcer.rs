use crate::models::{params_map, AppError, ScannedEntry, SourceKind, StartupEntry};
use std::path::Path;

pub const SELF_AUTORUN_NAME: &str = "AutorunGuard";
pub const SELF_TASK_LOCATION: &str = r"\AutorunGuard";

/// Disables or quarantines a startup entry in Windows so it cannot run at next boot/logon.
/// Returns `Ok(Some(quarantine_path))` when a startup folder file was moved to quarantine.
pub fn disable_or_quarantine(
    entry: &StartupEntry,
    quarantine_dir: &Path,
) -> Result<Option<String>, AppError> {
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
pub fn delete_permanently(entry: &StartupEntry) -> Result<(), AppError> {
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
                        let detail = e.to_string();
                        AppError::with_params(
                            "startup_file_delete_failed",
                            format!(
                                "Failed to delete startup file (administrator rights may be required): {detail}"
                            ),
                            params_map([("detail", detail)]),
                        )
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
pub fn enable_or_restore(entry: &StartupEntry) -> Result<(), AppError> {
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
pub fn delete_quarantined_artifact(entry: &StartupEntry) -> Result<(), AppError> {
    if let Some(qpath) = &entry.quarantine_path {
        let p = Path::new(qpath);
        if p.exists() {
            std::fs::remove_file(p).map_err(|e| {
                let detail = e.to_string();
                AppError::with_params(
                    "quarantine_delete_failed",
                    format!("Failed to delete quarantined file: {detail}"),
                    params_map([("detail", detail)]),
                )
            })?;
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
pub fn set_self_autostart(enable: bool) -> Result<Option<ScannedEntry>, AppError> {
    #[cfg(windows)]
    {
        if enable {
            let exe = crate::win_utils::current_exe_string().ok_or_else(|| {
                let detail = "Could not determine path to AutorunGuard.exe".to_string();
                AppError::with_params(
                    "self_exe_path_failed",
                    detail.clone(),
                    params_map([("detail", detail)]),
                )
            })?;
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
fn registry_target(source: &SourceKind) -> Result<(winreg::HKEY, &'static str), AppError> {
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
        _ => {
            let detail = "Invalid source kind for registry operation".to_string();
            Err(AppError::with_params(
                "internal_error",
                detail.clone(),
                params_map([("detail", detail)]),
            ))
        }
    }
}

#[cfg(windows)]
fn delete_registry_value(source: &SourceKind, value_name: &str) -> Result<(), AppError> {
    use std::io::ErrorKind;
    use winreg::enums::*;
    use winreg::RegKey;

    let (hive, subkey) = registry_target(source)?;
    let root = RegKey::predef(hive);
    let key = match root.open_subkey_with_flags(subkey, KEY_SET_VALUE) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            let detail = e.to_string();
            return Err(AppError::with_params(
                "registry_access_denied",
                format!(
                    "Access denied to registry key {subkey} (run as administrator): {detail}"
                ),
                params_map([("subkey", subkey.to_string()), ("detail", detail)]),
            ));
        }
    };

    match key.delete_value(value_name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => {
            let detail = e.to_string();
            Err(AppError::with_params(
                "registry_delete_failed",
                format!("Failed to delete registry value '{value_name}': {detail}"),
                params_map([("name", value_name.to_string()), ("detail", detail)]),
            ))
        }
    }
}

#[cfg(windows)]
fn write_registry_value(
    source: &SourceKind,
    value_name: &str,
    command: &str,
    reg_value_type: Option<&str>,
) -> Result<(), AppError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winreg::enums::RegType;
    use winreg::{RegKey, RegValue};

    let (hive, subkey) = registry_target(source)?;
    let root = RegKey::predef(hive);
    let (key, _) = root.create_subkey(subkey).map_err(|e| {
        let detail = e.to_string();
        AppError::with_params(
            "registry_write_denied",
            format!(
                "Write access denied to registry key {subkey} (run as administrator): {detail}"
            ),
            params_map([("subkey", subkey.to_string()), ("detail", detail)]),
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
        key.set_raw_value(value_name, &raw).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "registry_write_failed",
                format!("Failed to write REG_EXPAND_SZ value '{value_name}': {detail}"),
                params_map([("name", value_name.to_string()), ("detail", detail)]),
            )
        })
    } else {
        key.set_value(value_name, &command).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "registry_write_failed",
                format!("Failed to write registry value '{value_name}': {detail}"),
                params_map([("name", value_name.to_string()), ("detail", detail)]),
            )
        })
    }
}

#[cfg(windows)]
fn quarantine_startup_file(
    entry: &StartupEntry,
    quarantine_dir: &Path,
) -> Result<String, AppError> {
    let src = Path::new(&entry.location);
    if !src.exists() {
        if let Some(existing_q) = &entry.quarantine_path {
            if Path::new(existing_q).exists() {
                return Ok(existing_q.clone());
            }
        }
        return Err(AppError::with_params(
            "startup_file_not_found",
            format!("Startup file not found: {}", entry.location),
            params_map([("path", entry.location.clone())]),
        ));
    }

    let _ = std::fs::create_dir_all(quarantine_dir);
    let safe_name = entry
        .name
        .replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_");
    // Append `.quarantined` so accidentally double-clicking in Explorer won't execute it.
    let dest = quarantine_dir.join(format!("{}_{}.quarantined", entry.id, safe_name));

    if std::fs::rename(src, &dest).is_err() {
        std::fs::copy(src, &dest).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "quarantine_copy_failed",
                format!("Failed to copy file to quarantine: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;
        std::fs::remove_file(src).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "startup_file_delete_failed",
                format!(
                    "Failed to delete original startup file (administrator rights may be required): {detail}"
                ),
                params_map([("detail", detail)]),
            )
        })?;
    }

    Ok(dest.to_string_lossy().to_string())
}

#[cfg(windows)]
fn restore_startup_file(entry: &StartupEntry) -> Result<(), AppError> {
    let dest = Path::new(&entry.location);
    if dest.exists() {
        return Ok(());
    }
    let Some(qpath) = &entry.quarantine_path else {
        return Err(AppError::new(
            "quarantine_missing",
            "File is missing from quarantine — restore is unavailable",
        ));
    };
    let src = Path::new(qpath);
    if !src.exists() {
        return Err(AppError::with_params(
            "quarantine_file_not_found",
            format!("Quarantined file not found: {qpath}"),
            params_map([("path", qpath.clone())]),
        ));
    }
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(src, dest).is_err() {
        std::fs::copy(src, dest).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "quarantine_restore_failed",
                format!("Failed to restore file from quarantine: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;
        let _ = std::fs::remove_file(src);
    }
    Ok(())
}

#[cfg(windows)]
fn validate_task_name(task_full_name: &str) -> Result<(), AppError> {
    let trimmed = task_full_name.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        let detail = format!("Invalid scheduled task name: '{task_full_name}'");
        return Err(AppError::with_params(
            "internal_error",
            detail.clone(),
            params_map([("detail", detail)]),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn set_scheduled_task_enabled(task_full_name: &str, enable: bool) -> Result<(), AppError> {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    validate_task_name(task_full_name)?;

    let flag = if enable { "/ENABLE" } else { "/DISABLE" };
    let output = Command::new(system32_exe("schtasks.exe"))
        .args(["/Change", "/TN", task_full_name, flag])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_spawn_failed",
                format!("Failed to launch schtasks.exe: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(AppError::with_params(
            "schtasks_failed",
            format!(
                "schtasks failed for '{task_full_name}' (administrator rights may be required): {detail}"
            ),
            params_map([("task", task_full_name.to_string()), ("detail", detail)]),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn delete_scheduled_task(task_full_name: &str) -> Result<(), AppError> {
    use crate::win_utils::{system32_exe, CREATE_NO_WINDOW};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    validate_task_name(task_full_name)?;

    let output = Command::new(system32_exe("schtasks.exe"))
        .args(["/Delete", "/TN", task_full_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_spawn_failed",
                format!("Failed to launch schtasks.exe: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        // If task is already gone, treat deletion as idempotent success.
        let lower = detail.to_lowercase();
        if lower.contains("cannot find") || lower.contains("не удается найти") || lower.contains("не удаётся найти") {
            return Ok(());
        }
        return Err(AppError::with_params(
            "schtasks_delete_failed",
            format!(
                "Failed to delete scheduled task '{task_full_name}' (administrator rights may be required): {detail}"
            ),
            params_map([("task", task_full_name.to_string()), ("detail", detail)]),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn create_elevated_self_task(command: &str) -> Result<(), AppError> {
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
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_spawn_failed",
                format!("Failed to launch schtasks.exe: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(AppError::with_params(
            "self_autostart_task_failed",
            format!("Failed to create AutorunGuard autostart task: {detail}"),
            params_map([("detail", detail)]),
        ));
    }
    Ok(())
}
