use crate::models::{params_map, AppError, ScannedEntry, SourceKind, StartupEntry};
use std::path::{Component, Path, PathBuf};

pub const SELF_AUTORUN_NAME: &str = "AutorunGuard";
pub const SELF_TASK_LOCATION: &str = r"\AutorunGuard";

/// Validates that an entry ID contains only ASCII alphanumeric characters, `-`, or `_`.
/// Prevents path traversal (`..`, `/`, `\`, `:`) when constructing quarantine filenames.
pub fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn component_eq_ci(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn path_starts_with_ci(path: &Path, base: &Path) -> bool {
    let mut p_it = path.components();
    for b in base.components() {
        let Some(p) = p_it.next() else {
            return false;
        };
        if !component_eq_ci(p.as_os_str(), b.as_os_str()) {
            return false;
        }
    }
    true
}

/// Checks that `path` exists, canonicalizes cleanly, and lives strictly inside `dir`
/// (case-insensitive on Windows). Rejects `..` escapes, symlinks pointing outside `dir`,
/// and `dir` itself.
pub fn is_path_within(path: &Path, dir: &Path) -> bool {
    let (Ok(canon_dir), Ok(canon_path)) = (std::fs::canonicalize(dir), std::fs::canonicalize(path))
    else {
        return false;
    };
    if !path_starts_with_ci(&canon_path, &canon_dir) {
        return false;
    }
    // Require strictly inside `dir`, not equal to `dir` itself.
    canon_path.components().count() > canon_dir.components().count()
}

/// Validates a quarantine path string (for both existing and non-existing files during import).
pub fn is_quarantine_path_allowed(qpath: &str, quarantine_dir: &Path) -> bool {
    let p = Path::new(qpath);
    if p.components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    if std::fs::symlink_metadata(p).is_ok() {
        return is_path_within(p, quarantine_dir);
    }
    let (Some(parent), Some(file_name)) = (p.parent(), p.file_name()) else {
        return false;
    };
    if file_name.is_empty() {
        return false;
    }
    let (Ok(canon_dir), Ok(canon_parent)) = (
        std::fs::canonicalize(quarantine_dir),
        std::fs::canonicalize(parent),
    ) else {
        return false;
    };
    path_starts_with_ci(&canon_parent, &canon_dir)
}

fn startup_folder_for_source(source: &SourceKind) -> Option<PathBuf> {
    match source {
        SourceKind::StartupFolderUser => std::env::var("APPDATA").ok().map(|appdata| {
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        }),
        SourceKind::StartupFolderAllUsers => std::env::var("ProgramData").ok().map(|programdata| {
            PathBuf::from(programdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        }),
        _ => None,
    }
}

/// Validates that a `StartupFolderUser` / `StartupFolderAllUsers` location resides inside
/// the corresponding real Windows Startup folder (without parent traversal or symlink escape).
pub fn is_startup_location_allowed(source: &SourceKind, location: &str) -> bool {
    let Some(allowed_dir) = startup_folder_for_source(source) else {
        return false;
    };
    let loc = Path::new(location);
    if loc
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let Some(file_name) = loc.file_name() else {
        return false;
    };
    if file_name.is_empty() {
        return false;
    }
    if std::fs::symlink_metadata(loc).is_ok() {
        return is_path_within(loc, &allowed_dir);
    }
    let Some(parent) = loc.parent() else {
        return false;
    };
    let (Ok(canon_dir), Ok(canon_parent)) = (
        std::fs::canonicalize(&allowed_dir),
        std::fs::canonicalize(parent),
    ) else {
        return false;
    };
    path_starts_with_ci(&canon_parent, &canon_dir)
}

fn invalid_path_error(detail: String) -> AppError {
    AppError::with_params(
        "internal_error",
        detail.clone(),
        params_map([("detail", detail)]),
    )
}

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
                crate::tasks_com::set_task_enabled(&entry.location, false)?;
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
/// or Scheduled Task via native COM API).
pub fn delete_permanently(entry: &StartupEntry, quarantine_dir: &Path) -> Result<(), AppError> {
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
                let _ = remove_startup_approved_value(&entry.source, &entry.name);
            }
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => {
                if !is_startup_location_allowed(&entry.source, &entry.location) {
                    return Err(invalid_path_error(format!(
                        "Refusing to delete path outside Startup folder: {}",
                        entry.location
                    )));
                }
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
                delete_quarantined_artifact(entry, quarantine_dir)?;
                let _ = remove_startup_approved_value(&entry.source, &entry.name);
            }
            SourceKind::ScheduledTask => {
                crate::tasks_com::delete_task(&entry.location)?;
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        delete_quarantined_artifact(entry, quarantine_dir)
    }
}

/// Restores or re-enables a startup entry in Windows.
pub fn enable_or_restore(entry: &StartupEntry, quarantine_dir: &Path) -> Result<(), AppError> {
    #[cfg(windows)]
    {
        match entry.source {
            SourceKind::RegistryHkcuRun
            | SourceKind::RegistryHkcuRunOnce
            | SourceKind::RegistryHklmRun
            | SourceKind::RegistryHklmRunOnce
            | SourceKind::RegistryWow64Run
            | SourceKind::RegistryWow64RunOnce => {
                write_registry_value(
                    &entry.source,
                    &entry.name,
                    &entry.command,
                    entry.reg_value_type.as_deref(),
                )?;
                ensure_startup_approved_enabled(&entry.source, &entry.name)
            }
            SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers => {
                restore_startup_file(entry, quarantine_dir)?;
                ensure_startup_approved_enabled(&entry.source, &entry.name)
            }
            SourceKind::ScheduledTask => {
                crate::tasks_com::set_task_enabled(&entry.location, true)
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (entry, quarantine_dir);
        Ok(())
    }
}

/// Removes a quarantined startup folder file from disk if it exists and is contained in `quarantine_dir`.
pub fn delete_quarantined_artifact(
    entry: &StartupEntry,
    quarantine_dir: &Path,
) -> Result<(), AppError> {
    if let Some(qpath) = &entry.quarantine_path {
        let p = Path::new(qpath);
        if std::fs::symlink_metadata(p).is_ok() {
            if !is_path_within(p, quarantine_dir) {
                return Err(invalid_path_error(format!(
                    "Refusing to delete quarantined path outside quarantine directory: {qpath}"
                )));
            }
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
/// in Task Scheduler via COM so AutorunGuard restarts elevated without a UAC prompt.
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
                crate::tasks_com::create_elevated_logon_task(
                    SELF_AUTORUN_NAME,
                    &exe,
                    "--minimized",
                )?;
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
                if crate::tasks_com::task_exists(SELF_TASK_LOCATION) {
                    return Err(AppError::new(
                        "self_autostart_admin_required",
                        "Administrator rights are required to manage the elevated AutorunGuard scheduled task",
                    ));
                }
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
            let task_present = crate::tasks_com::task_exists(SELF_TASK_LOCATION);
            if task_present && !crate::win_utils::is_elevated() {
                return Err(AppError::new(
                    "self_autostart_admin_required",
                    "Administrator rights are required to remove the elevated AutorunGuard scheduled task",
                ));
            }
            let _ = delete_registry_value(&SourceKind::RegistryHkcuRun, SELF_AUTORUN_NAME);
            if task_present {
                crate::tasks_com::delete_task(SELF_TASK_LOCATION)?;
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
fn truncate_filename_utf8(name: &str, max_chars: usize) -> String {
    if name.chars().count() <= max_chars {
        return name.to_string();
    }
    if let Some(dot) = name.rfind('.') {
        let ext = &name[dot..];
        let ext_chars = ext.chars().count();
        if dot > 0 && ext_chars <= 16 && ext_chars < max_chars {
            let stem_budget = max_chars - ext_chars;
            let stem: String = name[..dot].chars().take(stem_budget).collect();
            return format!("{stem}{ext}");
        }
    }
    name.chars().take(max_chars).collect()
}

#[cfg(windows)]
fn quarantine_startup_file(
    entry: &StartupEntry,
    quarantine_dir: &Path,
) -> Result<String, AppError> {
    if !is_safe_id(&entry.id) {
        return Err(invalid_path_error(format!(
            "Unsafe entry id for quarantine: {}",
            entry.id
        )));
    }
    if !is_startup_location_allowed(&entry.source, &entry.location) {
        return Err(invalid_path_error(format!(
            "Refusing to quarantine path outside Startup folder: {}",
            entry.location
        )));
    }

    let src = Path::new(&entry.location);
    if !src.exists() {
        if let Some(existing_q) = &entry.quarantine_path {
            let eq = Path::new(existing_q);
            if eq.exists() && is_path_within(eq, quarantine_dir) {
                return Ok(existing_q.clone());
            }
        }
        return Err(AppError::with_params(
            "startup_file_not_found",
            format!("Startup file not found: {}", entry.location),
            params_map([("path", entry.location.clone())]),
        ));
    }

    std::fs::create_dir_all(quarantine_dir).map_err(|e| {
        let detail = e.to_string();
        AppError::with_params(
            "quarantine_copy_failed",
            format!("Failed to prepare quarantine directory: {detail}"),
            params_map([("detail", detail)]),
        )
    })?;
    let safe_name = truncate_filename_utf8(
        &entry
            .name
            .replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_"),
        100,
    );
    // Append `.quarantined` so accidentally double-clicking in Explorer won't execute it.
    let dest = quarantine_dir.join(format!("{}_{}.quarantined", entry.id, safe_name));
    let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_dest = quarantine_dir.join(format!(
        "{}_{}.{}_{}.quarantined.tmp",
        entry.id,
        safe_name,
        std::process::id(),
        nonce
    ));

    // Copy to a unique sibling temp file first so a failed delete of `src` never destroys
    // a pre-existing `dest` quarantine backup.
    std::fs::copy(src, &tmp_dest).map_err(|e| {
        let detail = e.to_string();
        AppError::with_params(
            "quarantine_copy_failed",
            format!("Failed to copy file to quarantine: {detail}"),
            params_map([("detail", detail)]),
        )
    })?;
    if let Err(e) = std::fs::remove_file(src) {
        let _ = std::fs::remove_file(&tmp_dest);
        let detail = e.to_string();
        return Err(AppError::with_params(
            "startup_file_delete_failed",
            format!(
                "Failed to delete original startup file (administrator rights may be required): {detail}"
            ),
            params_map([("detail", detail)]),
        ));
    }
    if crate::win_utils::atomic_replace_file(&tmp_dest, &dest).is_ok() {
        Ok(dest.to_string_lossy().to_string())
    } else {
        // `src` was already removed and `tmp_dest` safely holds the quarantined copy inside
        // `quarantine_dir`. Track `tmp_dest` rather than returning an error and orphaning the file.
        Ok(tmp_dest.to_string_lossy().to_string())
    }
}

#[cfg(windows)]
fn restore_startup_file(entry: &StartupEntry, quarantine_dir: &Path) -> Result<(), AppError> {
    if !is_startup_location_allowed(&entry.source, &entry.location) {
        return Err(invalid_path_error(format!(
            "Refusing to restore startup file outside Startup folder: {}",
            entry.location
        )));
    }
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
    if !is_path_within(src, quarantine_dir) {
        return Err(invalid_path_error(format!(
            "Refusing to restore file outside quarantine directory: {qpath}"
        )));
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
fn startup_approved_target(source: &SourceKind) -> Option<(winreg::HKEY, &'static str)> {
    use winreg::enums::*;
    match source {
        SourceKind::RegistryHkcuRun => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
        SourceKind::RegistryHklmRun => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
        SourceKind::RegistryWow64Run => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        )),
        SourceKind::StartupFolderUser => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        )),
        SourceKind::StartupFolderAllUsers => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        )),
        _ => None,
    }
}

/// If Windows Task Manager previously disabled this entry in `Explorer\StartupApproved`,
/// resets its state byte to enabled (`0x02`) so restoring the entry actually takes effect.
#[cfg(windows)]
fn ensure_startup_approved_enabled(source: &SourceKind, value_name: &str) -> Result<(), AppError> {
    use std::io::ErrorKind;
    use winreg::enums::*;
    use winreg::{RegKey, RegValue};

    let Some((hive, subkey)) = startup_approved_target(source) else {
        return Ok(());
    };

    let root = RegKey::predef(hive);
    let key = match root.open_subkey_with_flags(subkey, KEY_READ | KEY_SET_VALUE) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            // Only fail if the value is actually present and disabled in StartupApproved.
            let is_disabled = root
                .open_subkey_with_flags(subkey, KEY_READ)
                .ok()
                .and_then(|ro| ro.get_raw_value(value_name).ok())
                .and_then(|raw| raw.bytes.first().copied())
                .map(|b| (b & 1) == 1)
                .unwrap_or(false);
            if !is_disabled {
                return Ok(());
            }
            let detail = e.to_string();
            return Err(AppError::with_params(
                "registry_write_denied",
                format!(
                    "Write access denied to registry key {subkey} (run as administrator): {detail}"
                ),
                params_map([("subkey", subkey.to_string()), ("detail", detail)]),
            ));
        }
    };

    let is_disabled = key
        .get_raw_value(value_name)
        .ok()
        .and_then(|raw| raw.bytes.first().copied())
        .map(|b| (b & 1) == 1)
        .unwrap_or(false);

    if is_disabled {
        let enabled_bytes = vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let raw = RegValue {
            bytes: enabled_bytes,
            vtype: RegType::REG_BINARY,
        };
        key.set_raw_value(value_name, &raw).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "registry_write_failed",
                format!("Failed to update StartupApproved for '{value_name}': {detail}"),
                params_map([("name", value_name.to_string()), ("detail", detail)]),
            )
        })?;
    }

    Ok(())
}

#[cfg(windows)]
fn remove_startup_approved_value(source: &SourceKind, value_name: &str) -> Result<(), AppError> {
    use std::io::ErrorKind;
    use winreg::enums::*;
    use winreg::RegKey;

    let Some((hive, subkey)) = startup_approved_target(source) else {
        return Ok(());
    };
    let root = RegKey::predef(hive);
    let Ok(key) = root.open_subkey_with_flags(subkey, KEY_SET_VALUE) else {
        return Ok(());
    };
    match key.delete_value(value_name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => {
            let detail = e.to_string();
            Err(AppError::with_params(
                "registry_delete_failed",
                format!("Failed to delete StartupApproved value '{value_name}': {detail}"),
                params_map([("name", value_name.to_string()), ("detail", detail)]),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_safe_id_allows_alnum_dash_underscore_and_rejects_traversal() {
        assert!(is_safe_id("abc123_DEF-456"));
        assert!(!is_safe_id(""));
        assert!(!is_safe_id("../evil"));
        assert!(!is_safe_id(r"..\..\evil"));
        assert!(!is_safe_id("a/b"));
        assert!(!is_safe_id("C:file"));
    }

    #[test]
    fn path_containment_and_quarantine_validation_work() {
        let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "autorun-guard-enforcer-test-{}-{nonce}",
            std::process::id()
        ));
        let qdir = root.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();

        let inside_existing = qdir.join("id1_app.lnk.quarantined");
        std::fs::write(&inside_existing, b"test").unwrap();

        let outside_existing = root.join("outside.txt");
        std::fs::write(&outside_existing, b"outside").unwrap();

        assert!(is_path_within(&inside_existing, &qdir));
        assert!(!is_path_within(&qdir, &qdir));
        assert!(!is_path_within(&outside_existing, &qdir));

        assert!(is_quarantine_path_allowed(
            &inside_existing.to_string_lossy(),
            &qdir
        ));
        let inside_nonexistent = qdir.join("id2_future.quarantined");
        assert!(is_quarantine_path_allowed(
            &inside_nonexistent.to_string_lossy(),
            &qdir
        ));
        assert!(!is_quarantine_path_allowed(
            &outside_existing.to_string_lossy(),
            &qdir
        ));
        let traversal = qdir.join("..").join("outside.txt");
        assert!(!is_quarantine_path_allowed(
            &traversal.to_string_lossy(),
            &qdir
        ));

        let _ = std::fs::remove_dir_all(&root);
    }
}
