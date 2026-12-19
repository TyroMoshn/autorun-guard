use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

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
                CloseHandle, GetLastError, ERROR_ALREADY_EXISTS,
            };
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let name = to_wide_null(r"Local\AutorunGuard_SingleInstance_Mutex");
            unsafe {
                let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
                if handle.is_null() {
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
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                let name = to_wide_null(r"Local\AutorunGuard_SingleInstance_Mutex");
                unsafe {
                    let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
                    if !handle.is_null() {
                        *guard = Some(handle as isize);
                    }
                }
            }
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

#[cfg(windows)]
fn focus_existing_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    let title = to_wide_null("AutorunGuard — Whitelist автозапуска");
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

/// Resolves an executable inside `%SystemRoot%\System32` (preventing PATH/CWD hijacking).
pub fn system32_exe(relative_path: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(relative_path)
}

/// Resolves an executable inside `%SystemRoot%` (e.g. `explorer.exe`).
pub fn windows_exe(exe_name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join(exe_name)
}

/// Atomically replaces `dst` with `src` using `MoveFileExW` on Windows.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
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
            let err = std::io::Error::last_os_error();
            return Err(format!("Ошибка атомарной замены файла: {err}"));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst).map_err(|e| format!("Ошибка переименования файла: {e}"))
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
pub fn relaunch_as_admin() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe =
        std::env::current_exe().map_err(|e| format!("Не удалось определить путь к exe: {e}"))?;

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
        return Err("Запуск от имени администратора был отменён или завершился ошибкой".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Повышение прав через UAC доступно только в Windows".to_string())
}

/// Opens a folder in Windows Explorer using full `%SystemRoot%\explorer.exe` path.
#[cfg(windows)]
pub fn open_folder_in_explorer(path: &Path) -> Result<(), String> {
    std::process::Command::new(windows_exe("explorer.exe"))
        .arg(path)
        .spawn()
        .map_err(|e| format!("Не удалось открыть проводник: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_folder_in_explorer(_path: &Path) -> Result<(), String> {
    Err("Открытие проводника доступно только в Windows".to_string())
}

/// Extracts the executable/file path from a startup command line and reveals it in Explorer.
#[cfg(windows)]
pub fn reveal_command_in_explorer(command: &str, location: &str) -> Result<(), String> {
    let target = extract_existing_path(command)
        .or_else(|| {
            let loc = PathBuf::from(location);
            if loc.exists() {
                Some(loc)
            } else {
                None
            }
        })
        .ok_or_else(|| "Не удалось найти файл на диске по этой команде".to_string())?;

    let mut arg = std::ffi::OsString::from("/select,");
    arg.push(target.as_os_str());
    std::process::Command::new(windows_exe("explorer.exe"))
        .arg(arg)
        .spawn()
        .map_err(|e| format!("Не удалось открыть проводник: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn reveal_command_in_explorer(_command: &str, _location: &str) -> Result<(), String> {
    Err("Открытие расположения файла доступно только в Windows".to_string())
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

pub fn current_exe_string() -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
}
