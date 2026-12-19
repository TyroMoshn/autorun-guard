use std::sync::Arc;
use tokio::sync::Notify;

/// Spawns an event-driven OS watcher thread on Windows using `RegNotifyChangeKeyValue`
/// and `FindFirstChangeNotificationW`, signaling `change_notify` whenever any monitored
/// Registry Run/RunOnce key or Startup folder changes.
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
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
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

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    enum WatchKind {
        Registry { hkey: HKEY, event: HANDLE },
        Folder { handle: HANDLE },
    }

    impl WatchKind {
        fn wait_handle(&self) -> HANDLE {
            match self {
                WatchKind::Registry { event, .. } => *event,
                WatchKind::Folder { handle } => *handle,
            }
        }

        fn arm(&self) -> bool {
            match self {
                WatchKind::Registry { hkey, event } => unsafe {
                    ResetEvent(*event);
                    RegNotifyChangeKeyValue(
                        *hkey,
                        0,
                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                        *event,
                        1,
                    ) == 0
                },
                WatchKind::Folder { handle } => unsafe { FindNextChangeNotification(*handle) != 0 },
            }
        }
    }

    impl Drop for WatchKind {
        fn drop(&mut self) {
            match self {
                WatchKind::Registry { hkey, event } => unsafe {
                    // Close the registry key before the event handle so RegNotifyChangeKeyValue
                    // cannot reference a dangling event handle during teardown.
                    RegCloseKey(*hkey);
                    CloseHandle(*event);
                },
                WatchKind::Folder { handle } => unsafe {
                    FindCloseChangeNotification(*handle);
                },
            }
        }
    }

    let mut watches: Vec<WatchKind> = Vec::new();

    let reg_targets: &[(HKEY, &str)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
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
    ];

    for &(hive, subkey) in reg_targets {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(hive, subkey_w.as_ptr(), 0, KEY_NOTIFY, &mut hkey) };
        if status == 0 && !hkey.is_null() {
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if !event.is_null() {
                let w = WatchKind::Registry { hkey, event };
                if w.arm() {
                    watches.push(w);
                }
            } else {
                unsafe { RegCloseKey(hkey) };
            }
        }
    }

    let mut folder_paths: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        folder_paths.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Ok(programdata) = std::env::var("ProgramData") {
        folder_paths.push(
            PathBuf::from(programdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }

    let dir_flags =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
    for dir in folder_paths {
        if !dir.is_dir() {
            continue;
        }
        let dir_w: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { FindFirstChangeNotificationW(dir_w.as_ptr(), 0, dir_flags) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            watches.push(WatchKind::Folder { handle });
        }
    }

    if watches.is_empty() {
        return;
    }

    loop {
        let handles: Vec<HANDLE> = watches.iter().map(WatchKind::wait_handle).collect();
        let wait_res = unsafe {
            WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
        };

        let idx = wait_res.wrapping_sub(WAIT_OBJECT_0) as usize;
        if idx >= watches.len() {
            // Unexpected wait error; back off briefly to avoid busy spinning.
            std::thread::sleep(std::time::Duration::from_secs(2));
            continue;
        }

        // Re-arm the triggered watch immediately so no subsequent changes are missed.
        // Drop dead handles so WaitForMultipleObjects cannot spin on an invalid/failed watch.
        if !watches[idx].arm() {
            watches.swap_remove(idx);
        }

        // Coalesce rapid multi-key/multi-file writes from installers into a single scan.
        std::thread::sleep(std::time::Duration::from_millis(250));
        change_notify.notify_one();

        if watches.is_empty() {
            break;
        }
    }
}
