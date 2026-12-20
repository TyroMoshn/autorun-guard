use std::sync::Arc;
use tokio::sync::Notify;

/// Spawns an event-driven OS watcher thread on Windows using `RegNotifyChangeKeyValue`
/// and `FindFirstChangeNotificationW`, signaling `change_notify` whenever any monitored
/// Registry Run/RunOnce/StartupApproved key or Startup folder changes.
///
/// Consumes ~0% CPU while idle and delivers sub-second detection without aggressive polling.
pub fn spawn_os_watcher(change_notify: Arc<Notify>) {
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("autorun-os-watcher".to_string())
            .spawn(move || {
                run_windows_watcher(change_notify);
            })
            .ok();
    }

    #[cfg(not(windows))]
    {
        let _ = change_notify;
    }
}

#[cfg(windows)]
fn run_windows_watcher(change_notify: Arc<Notify>) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    const PENDING_RETRY_MS: u32 = 30_000;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    enum WatchKind {
        Registry {
            hive: HKEY,
            subkey: &'static str,
            hkey: HKEY,
            event: HANDLE,
        },
        Folder {
            dir: PathBuf,
            handle: HANDLE,
        },
    }

    impl WatchKind {
        fn wait_handle(&self) -> HANDLE {
            match self {
                WatchKind::Registry { event, .. } => *event,
                WatchKind::Folder { handle, .. } => *handle,
            }
        }

        fn arm(&self) -> bool {
            match self {
                WatchKind::Registry { hkey, event, .. } => unsafe {
                    ResetEvent(*event);
                    RegNotifyChangeKeyValue(
                        *hkey,
                        0,
                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                        *event,
                        1,
                    ) == 0
                },
                WatchKind::Folder { handle, .. } => unsafe {
                    FindNextChangeNotification(*handle) != 0
                },
            }
        }
    }

    impl Drop for WatchKind {
        fn drop(&mut self) {
            match self {
                WatchKind::Registry { hkey, event, .. } => unsafe {
                    // Close the registry key before the event handle so RegNotifyChangeKeyValue
                    // cannot reference a dangling event handle during teardown.
                    RegCloseKey(*hkey);
                    CloseHandle(*event);
                },
                WatchKind::Folder { handle, .. } => unsafe {
                    FindCloseChangeNotification(*handle);
                },
            }
        }
    }

    fn try_open_reg_watch(hive: HKEY, subkey: &'static str) -> Option<WatchKind> {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(hive, subkey_w.as_ptr(), 0, KEY_NOTIFY, &mut hkey) };
        if status == 0 && !hkey.is_null() {
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if !event.is_null() {
                let w = WatchKind::Registry {
                    hive,
                    subkey,
                    hkey,
                    event,
                };
                if w.arm() {
                    return Some(w);
                }
                // Drop `w` closes both hkey and event.
                return None;
            }
            unsafe { RegCloseKey(hkey) };
        }
        None
    }

    fn try_open_folder_watch(dir: &Path) -> Option<WatchKind> {
        if !dir.is_dir() {
            return None;
        }
        let dir_flags =
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        let dir_w: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { FindFirstChangeNotificationW(dir_w.as_ptr(), 0, dir_flags) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            Some(WatchKind::Folder {
                dir: dir.to_path_buf(),
                handle,
            })
        } else {
            None
        }
    }

    let mut watches: Vec<WatchKind> = Vec::new();
    let mut pending_reg: Vec<(HKEY, &'static str)> = vec![
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
    ];

    let mut pending_folders: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        pending_folders.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Ok(programdata) = std::env::var("ProgramData") {
        pending_folders.push(
            PathBuf::from(programdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }

    let attach_pending =
        |watches: &mut Vec<WatchKind>,
         pending_reg: &mut Vec<(HKEY, &'static str)>,
         pending_folders: &mut Vec<PathBuf>| {
            pending_reg.retain(|&(hive, subkey)| {
                if let Some(w) = try_open_reg_watch(hive, subkey) {
                    watches.push(w);
                    false
                } else {
                    true
                }
            });
            pending_folders.retain(|dir| {
                if let Some(w) = try_open_folder_watch(dir) {
                    watches.push(w);
                    false
                } else {
                    true
                }
            });
        };

    attach_pending(&mut watches, &mut pending_reg, &mut pending_folders);
    let mut last_retry = std::time::Instant::now();

    loop {
        if watches.is_empty() {
            if pending_reg.is_empty() && pending_folders.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(PENDING_RETRY_MS as u64));
            attach_pending(&mut watches, &mut pending_reg, &mut pending_folders);
            last_retry = std::time::Instant::now();
            continue;
        }

        let handles: Vec<HANDLE> = watches.iter().map(WatchKind::wait_handle).collect();
        let timeout = if pending_reg.is_empty() && pending_folders.is_empty() {
            INFINITE
        } else {
            PENDING_RETRY_MS
        };
        let wait_res = unsafe {
            WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout)
        };

        if wait_res == WAIT_TIMEOUT {
            attach_pending(&mut watches, &mut pending_reg, &mut pending_folders);
            last_retry = std::time::Instant::now();
            continue;
        }

        let idx = wait_res.wrapping_sub(WAIT_OBJECT_0) as usize;
        if idx >= watches.len() {
            // Unexpected wait error; back off briefly to avoid busy spinning.
            std::thread::sleep(std::time::Duration::from_secs(2));
            continue;
        }

        // Re-arm the triggered watch immediately so no subsequent changes are missed.
        // Move failed watches back to pending so transient key/folder delete+recreate recovers.
        if !watches[idx].arm() {
            let dead = watches.swap_remove(idx);
            match &dead {
                WatchKind::Registry { hive, subkey, .. } => {
                    pending_reg.push((*hive, *subkey));
                }
                WatchKind::Folder { dir, .. } => {
                    pending_folders.push(dir.clone());
                }
            }
        }

        // Retry pending watches periodically even during constant OS events so they are not starved.
        if (!pending_reg.is_empty() || !pending_folders.is_empty())
            && last_retry.elapsed() >= std::time::Duration::from_secs(10)
        {
            attach_pending(&mut watches, &mut pending_reg, &mut pending_folders);
            last_retry = std::time::Instant::now();
        }

        // Coalesce rapid multi-key/multi-file writes from installers into a single scan.
        std::thread::sleep(std::time::Duration::from_millis(250));
        change_notify.notify_one();
    }
}
