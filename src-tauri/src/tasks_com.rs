//! Native Windows Task Scheduler 2.0 COM integration.
//! Eliminates spawning `powershell.exe` and `schtasks.exe` (no AV/EDR false positives,
//! no OEM CP866 mojibake, no locale-dependent error string matching).

use crate::models::{AppError, ScannedEntry};

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::models::{params_map, SourceKind};
    use windows::core::{BSTR, GUID};
    use windows::Win32::Foundation::{
        E_ACCESSDENIED, RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_FALSE, VARIANT_TRUE,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{
        ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN,
        TASK_LOGON_INTERACTIVE_TOKEN, TASK_STATE_DISABLED,
    };
    use windows::Win32::System::Variant::VARIANT;

    /// CLSID_TaskScheduler (`{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}`).
    const CLSID_TASK_SCHEDULER: GUID = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);

    /// HRESULT for ERROR_FILE_NOT_FOUND (0x80070002) and ERROR_PATH_NOT_FOUND (0x80070003).
    const HRESULT_FILE_NOT_FOUND: i32 = 0x80070002_u32 as i32;
    const HRESULT_PATH_NOT_FOUND: i32 = 0x80070003_u32 as i32;

    struct ComGuard {
        should_uninit: bool,
    }

    impl ComGuard {
        fn init() -> Result<Self, String> {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                // COM is already initialized on this thread with another apartment model;
                // we can still use it without calling CoUninitialize.
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(format!("CoInitializeEx failed: 0x{:08X}", hr.0 as u32))
            }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    /// Keeps `service` before `_com` so the COM interface is always released before `CoUninitialize`.
    struct ComTaskSession {
        service: ITaskService,
        _com: ComGuard,
    }

    fn connect_service() -> Result<ComTaskSession, String> {
        let guard = ComGuard::init()?;
        let service: ITaskService =
            unsafe { CoCreateInstance(&CLSID_TASK_SCHEDULER, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| e.to_string())?;
        let empty = VARIANT::default();
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| e.to_string())?;
        Ok(ComTaskSession {
            service,
            _com: guard,
        })
    }

    /// Splits a full task path like `\Folder\Sub\MyTask` into (`\Folder\Sub`, `MyTask`).
    fn split_task_path(full_path: &str) -> Result<(&str, &str), AppError> {
        let trimmed = full_path.trim();
        if trimmed.is_empty()
            || !trimmed.starts_with('\\')
            || trimmed.contains('\0')
            || trimmed.contains('\r')
            || trimmed.contains('\n')
        {
            let detail = format!("Invalid scheduled task path: '{full_path}'");
            return Err(AppError::with_params(
                "internal_error",
                detail.clone(),
                params_map([("detail", detail)]),
            ));
        }

        if let Some(pos) = trimmed.rfind('\\') {
            let folder = if pos == 0 { "\\" } else { &trimmed[..pos] };
            let name = &trimmed[pos + 1..];
            if name.is_empty() {
                let detail = format!("Invalid scheduled task path: '{full_path}'");
                return Err(AppError::with_params(
                    "internal_error",
                    detail.clone(),
                    params_map([("detail", detail)]),
                ));
            }
            Ok((folder, name))
        } else {
            Ok(("\\", trimmed))
        }
    }

    fn walk_folder(folder: &ITaskFolder, out: &mut Vec<ScannedEntry>) {
        // 1. Inspect tasks in this folder (including hidden tasks).
        if let Ok(tasks) = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) } {
            if let Ok(count) = unsafe { tasks.Count() } {
                for idx in 1..=count {
                    let v_idx = VARIANT::from(idx);
                    let Ok(task) = (unsafe { tasks.get_Item(&v_idx) }) else {
                        continue;
                    };
                    let Ok(xml_bstr) = (unsafe { task.Xml() }) else {
                        continue;
                    };
                    let xml = xml_bstr.to_string();
                    if !super::xml_has_logon_or_boot_trigger(&xml) {
                        continue;
                    }

                    let name = unsafe { task.Name() }
                        .map(|b| b.to_string())
                        .unwrap_or_default();
                    if name.trim().is_empty() {
                        continue;
                    }
                    let path = unsafe { task.Path() }
                        .map(|b| b.to_string())
                        .unwrap_or_else(|_| format!("\\{name}"));

                    let enabled = unsafe { task.Enabled() }
                        .map(|b| b != VARIANT_FALSE)
                        .unwrap_or_else(|_| {
                            unsafe { task.State() }
                                .map(|st| st != TASK_STATE_DISABLED)
                                .unwrap_or(true)
                        });

                    let command = super::xml_extract_actions_command(&xml);

                    out.push(ScannedEntry {
                        name,
                        command,
                        location: path,
                        source: SourceKind::ScheduledTask,
                        enabled_in_system: enabled,
                        reg_value_type: None,
                        content_hash: None,
                    });
                }
            }
        }

        // 2. Recurse into subfolders, skipping `\Microsoft\Windows` built-in OS tasks.
        if let Ok(subfolders) = unsafe { folder.GetFolders(0) } {
            if let Ok(count) = unsafe { subfolders.Count() } {
                for idx in 1..=count {
                    let v_idx = VARIANT::from(idx);
                    let Ok(sub) = (unsafe { subfolders.get_Item(&v_idx) }) else {
                        continue;
                    };
                    let sub_path = unsafe { sub.Path() }
                        .map(|b| b.to_string())
                        .unwrap_or_default();
                    let lower = sub_path.to_lowercase();
                    if lower == r"\microsoft\windows" || lower.starts_with(r"\microsoft\windows\") {
                        continue;
                    }
                    walk_folder(&sub, out);
                }
            }
        }
    }

    pub fn scan_scheduled_tasks() -> Option<Vec<ScannedEntry>> {
        let session = connect_service().ok()?;
        let root = unsafe { session.service.GetFolder(&BSTR::from("\\")) }.ok()?;
        let mut out = Vec::new();
        walk_folder(&root, &mut out);
        Some(out)
    }

    pub fn task_exists(task_full_name: &str) -> bool {
        let Ok((folder_path, task_name)) = split_task_path(task_full_name) else {
            return false;
        };
        let Ok(session) = connect_service() else {
            return false;
        };
        let folder = match unsafe { session.service.GetFolder(&BSTR::from(folder_path)) } {
            Ok(f) => f,
            Err(e) if e.code() == E_ACCESSDENIED => return true,
            Err(_) => return false,
        };
        match unsafe { folder.GetTask(&BSTR::from(task_name)) } {
            Ok(_) => true,
            // Treat access denied as existing (we lack rights to inspect it);
            // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND and other lookup errors return false.
            Err(e) => e.code() == E_ACCESSDENIED,
        }
    }

    pub fn is_task_enabled(task_full_name: &str) -> bool {
        let Ok((folder_path, task_name)) = split_task_path(task_full_name) else {
            return false;
        };
        let Ok(session) = connect_service() else {
            return false;
        };
        let folder = match unsafe { session.service.GetFolder(&BSTR::from(folder_path)) } {
            Ok(f) => f,
            Err(e) if e.code() == E_ACCESSDENIED => return true,
            Err(_) => return false,
        };
        match unsafe { folder.GetTask(&BSTR::from(task_name)) } {
            Ok(task) => unsafe { task.Enabled() }
                .map(|b| b != VARIANT_FALSE)
                .unwrap_or_else(|_| {
                    unsafe { task.State() }
                        .map(|st| st != TASK_STATE_DISABLED)
                        .unwrap_or(true)
                }),
            Err(e) => e.code() == E_ACCESSDENIED,
        }
    }

    pub fn set_task_enabled(task_full_name: &str, enable: bool) -> Result<(), AppError> {
        let (folder_path, task_name) = split_task_path(task_full_name)?;
        let session = connect_service().map_err(|detail| {
            AppError::with_params(
                "schtasks_spawn_failed",
                format!("Failed to connect to Task Scheduler service: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let folder = unsafe { session.service.GetFolder(&BSTR::from(folder_path)) }.map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_failed",
                format!("Task Scheduler folder access failed for '{task_full_name}': {detail}"),
                params_map([("task", task_full_name.to_string()), ("detail", detail)]),
            )
        })?;

        let task = unsafe { folder.GetTask(&BSTR::from(task_name)) }.map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_failed",
                format!("Task '{task_full_name}' not found or inaccessible: {detail}"),
                params_map([("task", task_full_name.to_string()), ("detail", detail)]),
            )
        })?;

        let val = if enable { VARIANT_TRUE } else { VARIANT_FALSE };
        unsafe { task.SetEnabled(val) }.map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "schtasks_failed",
                format!(
                    "Failed to update task '{task_full_name}' (administrator rights may be required): {detail}"
                ),
                params_map([("task", task_full_name.to_string()), ("detail", detail)]),
            )
        })
    }

    pub fn delete_task(task_full_name: &str) -> Result<(), AppError> {
        let (folder_path, task_name) = split_task_path(task_full_name)?;
        let session = connect_service().map_err(|detail| {
            AppError::with_params(
                "schtasks_spawn_failed",
                format!("Failed to connect to Task Scheduler service: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let folder = match unsafe { session.service.GetFolder(&BSTR::from(folder_path)) } {
            Ok(f) => f,
            Err(e) => {
                let code = e.code().0;
                if code == HRESULT_FILE_NOT_FOUND || code == HRESULT_PATH_NOT_FOUND {
                    return Ok(());
                }
                let detail = e.to_string();
                return Err(AppError::with_params(
                    "schtasks_delete_failed",
                    format!(
                        "Failed to open task folder for '{task_full_name}' (administrator rights may be required): {detail}"
                    ),
                    params_map([("task", task_full_name.to_string()), ("detail", detail)]),
                ));
            }
        };

        match unsafe { folder.DeleteTask(&BSTR::from(task_name), 0) } {
            Ok(()) => Ok(()),
            Err(e) => {
                let code = e.code().0;
                if code == HRESULT_FILE_NOT_FOUND || code == HRESULT_PATH_NOT_FOUND {
                    return Ok(());
                }
                let detail = e.to_string();
                Err(AppError::with_params(
                    "schtasks_delete_failed",
                    format!(
                        "Failed to delete scheduled task '{task_full_name}' (administrator rights may be required): {detail}"
                    ),
                    params_map([("task", task_full_name.to_string()), ("detail", detail)]),
                ))
            }
        }
    }

    pub fn create_elevated_logon_task(
        task_name: &str,
        exe_path: &str,
        args: &str,
    ) -> Result<(), AppError> {
        let session = connect_service().map_err(|detail| {
            AppError::with_params(
                "self_autostart_task_failed",
                format!("Failed to connect to Task Scheduler service: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let root = unsafe { session.service.GetFolder(&BSTR::from("\\")) }.map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "self_autostart_task_failed",
                format!("Failed to open root Task Scheduler folder: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let xml = super::build_elevated_logon_task_xml(exe_path, args);
        let empty = VARIANT::default();
        unsafe {
            root.RegisterTask(
                &BSTR::from(task_name),
                &BSTR::from(xml.as_str()),
                TASK_CREATE_OR_UPDATE.0,
                &empty,
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
        }
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "self_autostart_task_failed",
                format!("Failed to create AutorunGuard autostart task: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        Ok(())
    }
}

#[cfg(windows)]
pub use imp::{
    create_elevated_logon_task, delete_task, is_task_enabled, scan_scheduled_tasks,
    set_task_enabled, task_exists,
};

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn scan_scheduled_tasks() -> Option<Vec<ScannedEntry>> {
    Some(Vec::new())
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn task_exists(_task_full_name: &str) -> bool {
    false
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn is_task_enabled(_task_full_name: &str) -> bool {
    false
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn set_task_enabled(_task_full_name: &str, _enable: bool) -> Result<(), AppError> {
    Ok(())
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn delete_task(_task_full_name: &str) -> Result<(), AppError> {
    Ok(())
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn create_elevated_logon_task(
    _task_name: &str,
    _exe_path: &str,
    _args: &str,
) -> Result<(), AppError> {
    Ok(())
}

/// Checks whether Task Scheduler XML contains an enabled `<LogonTrigger>` or `<BootTrigger>`
/// inside `<Triggers>` (ignoring XML comments and triggers explicitly marked `<Enabled>false</Enabled>`).
pub fn xml_has_logon_or_boot_trigger(xml: &str) -> bool {
    let cleaned = strip_xml_comments(xml);
    let Some(triggers_block) = extract_tag_inner(&cleaned, "Triggers") else {
        return false;
    };
    has_enabled_trigger(triggers_block, "LogonTrigger")
        || has_enabled_trigger(triggers_block, "BootTrigger")
}

/// Extracts all `<Exec>` and `<ComHandler>` actions from Task Scheduler XML.
pub fn xml_extract_actions_command(xml: &str) -> String {
    let cleaned = strip_xml_comments(xml);
    let Some(actions_block) = extract_tag_inner(&cleaned, "Actions") else {
        return String::new();
    };

    let mut commands = Vec::new();
    for exec in extract_all_tag_inners(actions_block, "Exec") {
        let cmd = extract_tag_inner(exec, "Command")
            .map(unescape_xml)
            .unwrap_or_default();
        let args = extract_tag_inner(exec, "Arguments")
            .map(unescape_xml)
            .unwrap_or_default();
        let combined = format!("{} {}", cmd.trim(), args.trim()).trim().to_string();
        if !combined.is_empty() {
            commands.push(combined);
        }
    }
    for com in extract_all_tag_inners(actions_block, "ComHandler") {
        if let Some(clsid) = extract_tag_inner(com, "ClassId") {
            let clean = unescape_xml(clsid).trim().to_string();
            if !clean.is_empty() {
                commands.push(format!("COM:{clean}"));
            }
        }
    }
    commands.join("; ")
}

/// Builds a Task Scheduler 1.2 XML definition for an elevated logon task.
pub fn build_elevated_logon_task_xml(exe_path: &str, args: &str) -> String {
    let escaped_exe = escape_xml(exe_path);
    let escaped_args = escape_xml(args);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AutorunGuard elevated startup monitoring</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escaped_exe}</Command>
      <Arguments>{escaped_args}</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

fn strip_xml_comments(xml: &str) -> String {
    if !xml.contains("<!--") {
        return xml.to_string();
    }
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn has_enabled_trigger(triggers_block: &str, tag: &str) -> bool {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut cursor = triggers_block;

    while let Some(start_idx) = cursor.find(&open_prefix) {
        let after_prefix = &cursor[start_idx + open_prefix.len()..];
        let Some(next_ch) = after_prefix.chars().next() else {
            break;
        };
        if !matches!(next_ch, '>' | ' ' | '\t' | '\r' | '\n' | '/') {
            cursor = after_prefix;
            continue;
        }
        let Some(open_end) = after_prefix.find('>') else {
            break;
        };
        // Self-closing `<LogonTrigger />` / `<BootTrigger />` defaults to Enabled=true in Task Scheduler.
        if after_prefix[..open_end].trim_end().ends_with('/') {
            return true;
        }
        let content_start = &after_prefix[open_end + 1..];
        let Some(close_idx) = content_start.find(&close_tag) else {
            break;
        };
        let inner = &content_start[..close_idx];
        let explicitly_disabled = extract_tag_inner(inner, "Enabled")
            .map(|val| {
                let v = val.trim();
                v.eq_ignore_ascii_case("false") || v == "0"
            })
            .unwrap_or(false);
        if !explicitly_disabled {
            return true;
        }
        cursor = &content_start[close_idx + close_tag.len()..];
    }

    false
}

fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    extract_all_tag_inners(xml, tag).into_iter().next()
}

fn extract_all_tag_inners<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut results = Vec::new();
    let mut cursor = xml;

    while let Some(start_idx) = cursor.find(&open_prefix) {
        let after_prefix = &cursor[start_idx + open_prefix.len()..];
        let Some(next_ch) = after_prefix.chars().next() else {
            break;
        };
        if !matches!(next_ch, '>' | ' ' | '\t' | '\r' | '\n' | '/') {
            cursor = after_prefix;
            continue;
        }
        let Some(open_end) = after_prefix.find('>') else {
            break;
        };
        // Skip self-closing tags like `<LogonTrigger />`.
        if after_prefix[..open_end].trim_end().ends_with('/') {
            cursor = &after_prefix[open_end + 1..];
            continue;
        }
        let content_start = &after_prefix[open_end + 1..];
        let Some(close_idx) = content_start.find(&close_tag) else {
            break;
        };
        results.push(&content_start[..close_idx]);
        cursor = &content_start[close_idx + close_tag.len()..];
    }

    results
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "quot" => Some('"'),
                "apos" => Some('\''),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                _ => {
                    if let Some(hex) = entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        None
                    }
                }
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_logon_trigger_and_exec_action() {
        let xml = r#"
        <Task version="1.2">
          <Triggers>
            <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
          </Triggers>
          <Actions Context="Author">
            <Exec>
              <Command>"C:\Program Files\App &amp; Co\app.exe"</Command>
              <Arguments>--minimized --flag=&quot;1&quot;</Arguments>
            </Exec>
          </Actions>
        </Task>
        "#;
        assert!(xml_has_logon_or_boot_trigger(xml));
        assert_eq!(
            xml_extract_actions_command(xml),
            r#""C:\Program Files\App & Co\app.exe" --minimized --flag="1""#
        );
    }

    #[test]
    fn ignores_time_only_trigger() {
        let xml = r#"
        <Task version="1.2">
          <Triggers>
            <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger>
          </Triggers>
          <Actions>
            <ComHandler><ClassId>{1234-5678}</ClassId></ComHandler>
          </Actions>
        </Task>
        "#;
        assert!(!xml_has_logon_or_boot_trigger(xml));
        assert_eq!(xml_extract_actions_command(xml), "COM:{1234-5678}");
    }

    #[test]
    fn ignores_disabled_and_commented_logon_triggers() {
        let xml = r#"
        <Task version="1.2">
          <Triggers>
            <!-- <LogonTrigger><Enabled>true</Enabled></LogonTrigger> -->
            <LogonTrigger><Enabled>false</Enabled></LogonTrigger>
            <BootTrigger><Enabled>FALSE</Enabled></BootTrigger>
            <LogonTrigger><Enabled>0</Enabled></LogonTrigger>
          </Triggers>
        </Task>
        "#;
        assert!(!xml_has_logon_or_boot_trigger(xml));
    }

    #[test]
    fn accepts_self_closing_and_mixed_enabled_triggers() {
        let xml_self = r#"<Task><Triggers><BootTrigger /></Triggers></Task>"#;
        assert!(xml_has_logon_or_boot_trigger(xml_self));

        let xml_mixed = r#"
        <Task>
          <Triggers>
            <LogonTrigger><Enabled>false</Enabled></LogonTrigger>
            <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
          </Triggers>
        </Task>
        "#;
        assert!(xml_has_logon_or_boot_trigger(xml_mixed));
    }

    #[test]
    fn unescapes_numeric_entities_without_double_decoding() {
        let xml = r#"
        <Task>
          <Actions>
            <Exec>
              <Command>C:\Apps\A&#38;B\tool.exe</Command>
              <Arguments>--val=&#x22;ok&#x22; --literal=&amp;lt;</Arguments>
            </Exec>
          </Actions>
        </Task>
        "#;
        assert_eq!(
            xml_extract_actions_command(xml),
            r#"C:\Apps\A&B\tool.exe --val="ok" --literal=&lt;"#
        );
    }

    #[test]
    fn builds_valid_self_task_xml() {
        let xml = build_elevated_logon_task_xml(r"C:\Apps\A&B\AutorunGuard.exe", "--minimized");
        assert!(xml_has_logon_or_boot_trigger(&xml));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert_eq!(
            xml_extract_actions_command(&xml),
            r"C:\Apps\A&B\AutorunGuard.exe --minimized"
        );
    }
}
