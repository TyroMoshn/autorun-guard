use crate::models::{params_map, AppError};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(windows)]
const MAIN_WINDOW_PROP: &str = "AutorunGuard.MainWindow";
#[cfg(windows)]
const SHOW_WINDOW_EVENT_NAME: &str = r"Local\AutorunGuard_ShowWindow_Event";

/// Holds a process-wide named mutex on Windows to prevent multiple instances
/// from racing on whitelist.json and quarantine files.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: Mutex<Option<isize>>,
}

impl SingleInstanceGuard {
    /// Attempts to acquire the single-instance lock.
    /// Returns `None` if another instance is already running (and brings its window to front).
    pub fn acquire() -> Option<Self> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{
                CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
            };
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let name = to_wide_null(r"Local\AutorunGuard_SingleInstance_Mutex");
            unsafe {
                let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
                if handle.is_null() {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        // Elevated instance already holds the mutex with restricted ACL.
                        focus_existing_window();
                        return None;
                    }
                    // Fail open if mutex creation unexpectedly fails so app can still start.
                    return Some(Self {
                        handle: Mutex::new(None),
                    });
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(handle);
                    focus_existing_window();
                    return None;
                }
                Some(Self {
                    handle: Mutex::new(Some(handle as isize)),
                })
            }
        }

        #[cfg(not(windows))]
        {
            Some(Self {})
        }
    }

    /// Explicitly releases the single-instance mutex (e.g. right before UAC relaunch).
    pub fn release(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            use windows_sys::Win32::System::Threading::ReleaseMutex;

            let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(raw) = guard.take() {
                unsafe {
                    let handle = raw as HANDLE;
                    ReleaseMutex(handle);
                    CloseHandle(handle);
                }
            }
        }
    }

    /// Re-acquires the mutex if a UAC relaunch was cancelled by the user.
    pub fn reacquire(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                let name = to_wide_null(r"Local\AutorunGuard_SingleInstance_Mutex");
                unsafe {
                    let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
                    if !handle.is_null() {
                        if GetLastError() == ERROR_ALREADY_EXISTS {
                            CloseHandle(handle);
                        } else {
                            *guard = Some(handle as isize);
                        }
                    }
                }
            }
        }
    }

    /// Spawns a background listener for a named Win32 event so a second (even non-elevated)
    /// instance can reliably unhide and focus this (possibly elevated) window across UIPI.
    pub fn spawn_focus_listener(&self, on_focus: impl Fn() + Send + 'static) {
        #[cfg(windows)]
        {
            let _ = std::thread::Builder::new()
                .name("autorun-focus-listener".to_string())
                .spawn(move || {
                    run_focus_event_listener(on_focus);
                });
        }
        #[cfg(not(windows))]
        {
            let _ = on_focus;
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn path_to_wide_null(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Tags the main application window with a language-independent Win32 property so a
/// second instance can locate and focus it regardless of the active UI locale.
#[cfg(windows)]
pub fn tag_main_window(hwnd_raw: isize) {
    use windows_sys::Win32::Foundation::{HANDLE, HWND};
    use windows_sys::Win32::UI::WindowsAndMessaging::SetPropW;

    if hwnd_raw == 0 {
        return;
    }
    let prop = to_wide_null(MAIN_WINDOW_PROP);
    unsafe {
        SetPropW(hwnd_raw as HWND, prop.as_ptr(), 1isize as HANDLE);
    }
}

#[cfg(not(windows))]
pub fn tag_main_window(_hwnd_raw: isize) {}

/// Removes the locale-independent Win32 property when the main window is destroyed.
#[cfg(windows)]
pub fn untag_main_window(hwnd_raw: isize) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::RemovePropW;

    if hwnd_raw == 0 {
        return;
    }
    let prop = to_wide_null(MAIN_WINDOW_PROP);
    unsafe {
        RemovePropW(hwnd_raw as HWND, prop.as_ptr());
    }
}

#[cfg(not(windows))]
pub fn untag_main_window(_hwnd_raw: isize) {}

#[cfg(windows)]
fn run_focus_event_listener(on_focus: impl Fn() + Send + 'static) {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, BOOL, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};

    const SDDL_REVISION_1: u32 = 1;
    // Grant EVENT_MODIFY_STATE | SYNCHRONIZE to Interactive Users, full control to Admins & SYSTEM,
    // and Medium mandatory label so non-elevated launches can signal an elevated instance across UIPI.
    const FOCUS_EVENT_SDDL: &str = "D:(A;;0x00100002;;;IU)(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;ME)";

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> BOOL;
    }

    let name = to_wide_null(SHOW_WINDOW_EVENT_NAME);
    let event = unsafe {
        let sddl = to_wide_null(FOCUS_EVENT_SDDL);
        let mut sd: *mut c_void = std::ptr::null_mut();
        let sd_ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
            && !sd.is_null();

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let sa_ptr = if sd_ok {
            &sa as *const SECURITY_ATTRIBUTES
        } else {
            std::ptr::null()
        };
        let h = CreateEventW(sa_ptr, 0, 0, name.as_ptr());
        if !sd.is_null() {
            LocalFree(sd);
        }
        h
    };

    if event.is_null() {
        return;
    }

    loop {
        let res = unsafe { WaitForSingleObject(event, INFINITE) };
        if res == WAIT_OBJECT_0 {
            on_focus();
        } else {
            break;
        }
    }

    unsafe {
        CloseHandle(event);
    }
}

#[cfg(windows)]
fn focus_existing_window() {
    use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM};
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetPropW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    // Prefer signaling the running instance's named event so focusing works even across
    // Windows UIPI (non-elevated launcher -> elevated running AutorunGuard).
    let event_name = to_wide_null(SHOW_WINDOW_EVENT_NAME);
    let signaled = unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr());
        if !h.is_null() {
            let ok = SetEvent(h) != 0;
            CloseHandle(h);
            ok
        } else {
            false
        }
    };
    if signaled {
        return;
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let prop_ptr = lparam as *const u16;
        if !GetPropW(hwnd, prop_ptr).is_null() {
            let cmd = if IsIconic(hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            ShowWindow(hwnd, cmd);
            SetForegroundWindow(hwnd);
            return 0;
        }
        1
    }

    let prop = to_wide_null(MAIN_WINDOW_PROP);
    unsafe {
        EnumWindows(Some(enum_proc), prop.as_ptr() as LPARAM);
    }
}

/// Resolves an executable inside `%SystemRoot%` (e.g. `explorer.exe`).
#[cfg(windows)]
pub fn windows_exe(exe_name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join(exe_name)
}

/// Atomically replaces `dst` with `src` using `MoveFileExW` on Windows.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), AppError> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_w = path_to_wide_null(src);
        let dst_w = path_to_wide_null(dst);
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let detail = std::io::Error::last_os_error().to_string();
            return Err(AppError::with_params(
                "atomic_replace_failed",
                format!("Failed to atomically replace file: {detail}"),
                params_map([("detail", detail)]),
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "atomic_replace_failed",
                format!("Failed to replace file: {detail}"),
                params_map([("detail", detail)]),
            )
        })
    }
}

/// Returns true if the current process is running with elevated (Administrator) privileges.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut return_length: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_length,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Triggers a Windows UAC prompt to relaunch the current executable as Administrator.
#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), AppError> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| {
        let detail = e.to_string();
        AppError::with_params(
            "self_exe_path_failed",
            format!("Failed to determine executable path: {detail}"),
            params_map([("detail", detail)]),
        )
    })?;

    let verb = to_wide_null("runas");
    let file = path_to_wide_null(&exe);

    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };

    if (result as isize) <= 32 {
        return Err(AppError::new(
            "uac_cancelled",
            "Administrator relaunch was cancelled or failed",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), AppError> {
    Err(AppError::new(
        "uac_windows_only",
        "UAC elevation is only available on Windows",
    ))
}

/// Opens a folder in Windows Explorer using full `%SystemRoot%\explorer.exe` path.
#[cfg(windows)]
pub fn open_folder_in_explorer(path: &Path) -> Result<(), AppError> {
    std::process::Command::new(windows_exe("explorer.exe"))
        .arg(path)
        .spawn()
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "open_folder_failed",
                format!("Failed to open Explorer: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_folder_in_explorer(_path: &Path) -> Result<(), AppError> {
    Err(AppError::new(
        "windows_only",
        "Opening Explorer is only available on Windows",
    ))
}

/// Extracts the executable/file path from a startup command line and reveals it in Explorer.
#[cfg(windows)]
pub fn reveal_command_in_explorer(command: &str, location: &str) -> Result<(), AppError> {
    let target = extract_existing_path(command)
        .or_else(|| {
            let loc = PathBuf::from(location);
            if loc.exists() {
                Some(loc)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            AppError::new(
                "file_location_not_found",
                "Could not find the file on disk for this command",
            )
        })?;

    use std::os::windows::process::CommandExt;

    let mut arg = std::ffi::OsString::from("/select,\"");
    arg.push(target.as_os_str());
    arg.push("\"");
    std::process::Command::new(windows_exe("explorer.exe"))
        .raw_arg(arg)
        .spawn()
        .map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "open_folder_failed",
                format!("Failed to open Explorer: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;
    Ok(())
}

#[cfg(not(windows))]
pub fn reveal_command_in_explorer(_command: &str, _location: &str) -> Result<(), AppError> {
    Err(AppError::new(
        "windows_only",
        "Revealing file locations is only available on Windows",
    ))
}

#[cfg(windows)]
fn expand_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                if !var_name.is_empty() {
                    if let Ok(val) = std::env::var(&var_name) {
                        result.push_str(&val);
                        i = i + 2 + end_rel;
                        continue;
                    }
                }
            }
        }
        result.push(chars[i]);
        i += 1;
    }
    result
}

#[cfg(windows)]
fn extract_existing_path(command: &str) -> Option<PathBuf> {
    let expanded = expand_env_vars(command.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Quoted path: "C:\Path With Spaces\app.exe" --args
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let candidate = PathBuf::from(&rest[..end]);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    // 2. Whole string is a path
    let whole = PathBuf::from(trimmed);
    if whole.exists() {
        return Some(whole);
    }

    // 3. Unquoted path possibly containing spaces: try prefixes split by whitespace
    let mut prefix = String::new();
    for part in trimmed.split_whitespace() {
        if !prefix.is_empty() {
            prefix.push(' ');
        }
        prefix.push_str(part);
        let p = PathBuf::from(&prefix);
        if p.is_file() {
            return Some(p);
        }
    }

    None
}

#[cfg(windows)]
pub fn current_exe_string() -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
}
