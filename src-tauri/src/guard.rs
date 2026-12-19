use crate::enforcer;
use crate::i18n;
use crate::models::{
    compute_entry_id, detect_critical_key, params_map, AppError, AppStateData, EntryStatus,
    GuardAlertPayload, GuardEvent, GuardSettings, ScannedEntry, SourceKind, StartupEntry,
    UiSnapshot, UiStats,
};
use crate::scanner;
use crate::storage::StoragePaths;
use crate::win_utils;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

enum EnforceReason {
    Tampered {
        old: String,
        new: String,
        is_command: bool,
    },
    Reappeared {
        location: String,
        source_key: &'static str,
    },
    NewEntry {
        source_key: &'static str,
        source_label: &'static str,
        command: String,
    },
}

struct PendingEnforce {
    entry: StartupEntry,
    reason: EnforceReason,
}

#[derive(Clone)]
pub struct GuardEngine {
    pub state: Arc<Mutex<AppStateData>>,
    /// Serializes scans and manual enforcer mutations to prevent TOCTOU races.
    pub op_lock: Arc<Mutex<()>>,
    pub paths: StoragePaths,
}

impl GuardEngine {
    pub fn new() -> Self {
        let paths = StoragePaths::resolve();
        let loaded = paths.load();
        Self {
            state: Arc::new(Mutex::new(loaded)),
            op_lock: Arc::new(Mutex::new(())),
            paths,
        }
    }

    pub fn lock_state(&self) -> MutexGuard<'_, AppStateData> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_op(&self) -> MutexGuard<'_, ()> {
        self.op_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn active_locale(&self) -> String {
        let state = self.lock_state();
        i18n::resolve_locale(state.settings.language.as_deref())
    }

    pub fn snapshot(&self) -> UiSnapshot {
        let state = self.lock_state();
        let mut allowed = 0;
        let mut disabled = 0;
        let mut blocked = 0;
        let mut pending = 0;
        let mut tampered = 0;
        let mut missing_allowed = 0;

        for e in &state.entries {
            match e.status {
                EntryStatus::Allowed => {
                    allowed += 1;
                    if !e.present_in_system {
                        missing_allowed += 1;
                    }
                }
                EntryStatus::Disabled => disabled += 1,
                EntryStatus::Blocked => blocked += 1,
                EntryStatus::Pending => pending += 1,
                EntryStatus::Tampered => tampered += 1,
            }
        }

        let self_task_active = state.entries.iter().any(|e| {
            e.source == SourceKind::ScheduledTask
                && e.location.eq_ignore_ascii_case(enforcer::SELF_TASK_LOCATION)
                && e.present_in_system
        });

        let settings = state.settings.clone();
        let active_locale = i18n::resolve_locale(settings.language.as_deref());

        let entries = state
            .entries
            .iter()
            .cloned()
            .map(|mut e| {
                if e.critical_key.is_none() {
                    e.critical_key = detect_critical_key(&e.name, &e.command);
                }
                e.critical_badge = None;
                e.critical_hint = None;
                e.source_label = e.source.label().to_string();
                e
            })
            .collect();

        UiSnapshot {
            is_admin: win_utils::is_elevated(),
            self_autostart: enforcer::is_self_hkcu_autostart_enabled() || self_task_active,
            initialized: state.initialized,
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            active_locale,
            settings,
            entries,
            events: state.events.clone(),
            stats: UiStats {
                total: state.entries.len(),
                allowed,
                disabled,
                blocked,
                pending,
                tampered,
                missing_allowed,
            },
        }
    }

    /// Runs a scan and reconciles the live Windows startup state against the whitelist.
    /// Holds `op_lock` across the cycle to prevent races, while never holding `state` mutex
    /// during external I/O or subprocess calls (`powershell.exe`, `schtasks.exe`).
    pub fn scan_and_enforce(&self, include_tasks: bool, app_handle: Option<&AppHandle>) {
        let _op_guard = self.lock_op();

        // Phase 1: Read scan configuration without holding state lock during scanning.
        let scan_tasks = {
            let s = self.lock_state();
            include_tasks && s.settings.scan_scheduled_tasks
        };

        // Phase 2: Perform live system scan (no state lock held).
        let scanned = scanner::scan_all(scan_tasks);
        let now = Utc::now().to_rfc3339();
        let mut alerts: Vec<GuardAlertPayload> = Vec::new();
        let mut to_enforce: Vec<PendingEnforce> = Vec::new();
        let mut changed = false;

        // Phase 3: Reconcile scanned items against in-memory state and queue enforcer work.
        {
            let mut state = self.lock_state();
            let active_locale = i18n::resolve_locale(state.settings.language.as_deref());

            if !state.initialized {
                let mut active_count = 0usize;
                for item in scanned {
                    let id = item.compute_id();
                    let status = if item.enabled_in_system {
                        active_count += 1;
                        EntryStatus::Allowed
                    } else {
                        EntryStatus::Disabled
                    };
                    state.entries.push(build_entry(
                        id,
                        &item,
                        status,
                        item.enabled_in_system,
                        None,
                        &now,
                    ));
                }
                state.initialized = true;
                state.push_event(GuardEvent::structured(
                    "info",
                    "init_whitelist",
                    "Whitelist initialized",
                    "System",
                    Some("system"),
                    format!(
                        "Baseline snapshot created: {active_count} active entries added to the whitelist"
                    ),
                    Some(params_map([("count", active_count.to_string())])),
                ));
                let _ = self.paths.save(&state);
                changed = true;
            } else {
                let guard_enabled = state.settings.guard_enabled;
                let auto_block = state.settings.auto_block_new;

                if reconcile_entries(
                    &mut state,
                    scanned,
                    scan_tasks,
                    guard_enabled,
                    auto_block,
                    &active_locale,
                    &now,
                    &mut to_enforce,
                    &mut alerts,
                ) {
                    changed = true;
                }
            }
        }

        // Phase 4: Execute enforcer calls WITHOUT holding the state mutex.
        let mut enforce_results = Vec::with_capacity(to_enforce.len());
        for job in to_enforce {
            let res = enforcer::disable_or_quarantine(&job.entry, &self.paths.quarantine_dir);
            enforce_results.push((job, res));
        }

        // Phase 5: Apply enforcer results under state lock and persist once.
        if !enforce_results.is_empty() || changed {
            let mut state = self.lock_state();
            let active_locale = i18n::resolve_locale(state.settings.language.as_deref());
            for (job, res) in enforce_results {
                let id = job.entry.id.clone();
                let name = job.entry.name.clone();
                let entry_opt = state.entries.iter_mut().find(|e| e.id == id);

                match (job.reason, res) {
                    (
                        EnforceReason::Tampered {
                            old,
                            new,
                            is_command,
                        },
                        Ok(qpath),
                    ) => {
                        if let Some(entry) = entry_opt {
                            entry.present_in_system = false;
                            if qpath.is_some() {
                                entry.quarantine_path = qpath;
                            }
                        }
                        if is_command {
                            state.push_event(GuardEvent::structured(
                                "block",
                                "tamper_blocked_command",
                                "Tampering blocked",
                                &name,
                                None,
                                format!("Was: {old} -> Now: {new}"),
                                Some(params_map([("old", old), ("new", new)])),
                            ));
                        } else {
                            state.push_event(GuardEvent::structured(
                                "block",
                                "tamper_blocked_file",
                                "Tampering blocked",
                                &name,
                                None,
                                format!("File contents changed (SHA-256: {old} -> {new})"),
                                Some(params_map([("old", old), ("new", new)])),
                            ));
                        }
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.tamper_blocked",
                            "block",
                            id,
                            &[("name", &name)],
                        ));
                    }
                    (EnforceReason::Tampered { .. }, Err(err)) => {
                        let err_msg = err.to_string();
                        state.push_event(GuardEvent::structured(
                            "error",
                            "tamper_block_failed",
                            "Tampering (block failed)",
                            &name,
                            None,
                            err_msg.clone(),
                            Some(params_map([("error", err_msg)])),
                        ));
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.tamper_block_failed",
                            "block",
                            id,
                            &[("name", &name)],
                        ));
                    }
                    (
                        EnforceReason::Reappeared {
                            location,
                            source_key,
                        },
                        Ok(qpath),
                    ) => {
                        if let Some(entry) = entry_opt {
                            entry.status = EntryStatus::Blocked;
                            entry.present_in_system = false;
                            if qpath.is_some() {
                                entry.quarantine_path = qpath;
                            }
                        }
                        state.push_event(GuardEvent::structured(
                            "block",
                            "repeat_blocked",
                            "Re-appearance blocked",
                            &name,
                            None,
                            format!("Location: {location}"),
                            Some(params_map([("location", location)])),
                        ));
                        let localized_source =
                            i18n::t(&active_locale, &format!("source.{source_key}"));
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.repeat_blocked",
                            "block",
                            id,
                            &[("name", &name), ("source", &localized_source)],
                        ));
                    }
                    (EnforceReason::Reappeared { .. }, Err(err)) => {
                        if let Some(entry) = entry_opt {
                            entry.status = EntryStatus::Pending;
                            entry.present_in_system = true;
                        }
                        let err_msg = err.to_string();
                        state.push_event(GuardEvent::structured(
                            "error",
                            "repeat_block_failed",
                            "Failed to block re-appearance",
                            &name,
                            None,
                            err_msg.clone(),
                            Some(params_map([("error", err_msg)])),
                        ));
                    }
                    (
                        EnforceReason::NewEntry {
                            source_key,
                            source_label,
                            command,
                        },
                        Ok(qpath),
                    ) => {
                        if let Some(entry) = entry_opt {
                            entry.status = EntryStatus::Blocked;
                            entry.present_in_system = false;
                            entry.quarantine_path = qpath;
                        }
                        state.push_event(GuardEvent::structured(
                            "block",
                            "new_blocked",
                            "New autorun entry blocked",
                            &name,
                            None,
                            format!("{source_label} | {command}"),
                            Some(params_map([
                                ("source_key", source_key.to_string()),
                                ("source", source_label.to_string()),
                                ("command", command),
                            ])),
                        ));
                        let localized_source =
                            i18n::t(&active_locale, &format!("source.{source_key}"));
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.new_blocked",
                            "block",
                            id,
                            &[("name", &name), ("source", &localized_source)],
                        ));
                    }
                    (EnforceReason::NewEntry { .. }, Err(err)) => {
                        let err_msg = err.to_string();
                        state.push_event(GuardEvent::structured(
                            "error",
                            "new_block_failed",
                            "New autorun (block failed)",
                            &name,
                            None,
                            err_msg.clone(),
                            Some(params_map([("error", err_msg)])),
                        ));
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.new_block_failed",
                            "warn",
                            id,
                            &[("name", &name)],
                        ));
                    }
                }
                changed = true;
            }

            if changed {
                let _ = self.paths.save(&state);
            }
        }

        // Phase 6: Notify UI + send native Windows toast notifications (visible when in tray).
        if let Some(app) = app_handle {
            if changed {
                let _ = app.emit("state-updated", ());
            }
            for alert in alerts {
                let _ = app
                    .notification()
                    .builder()
                    .title(&alert.title)
                    .body(&alert.message)
                    .show();
                let _ = app.emit("guard-alert", alert);
            }
        }
    }

    pub fn allow_entry(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.lock_state();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.status = EntryStatus::Allowed;
                entry.present_in_system = true;
                entry.original_command = None;
                entry.original_content_hash = None;
                entry.quarantine_path = None;
                entry.last_seen = Utc::now().to_rfc3339();
                let name = entry.name.clone();
                let loc = entry.location.clone();
                state.push_event(GuardEvent::structured(
                    "info",
                    "entry_allowed",
                    "Allowed (Whitelist)",
                    name,
                    None,
                    format!("Restored in {loc}"),
                    Some(params_map([("location", loc)])),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn disable_entry(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        let qpath = enforcer::disable_or_quarantine(&entry_clone, &self.paths.quarantine_dir)?;

        {
            let mut state = self.lock_state();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.status = EntryStatus::Disabled;
                entry.present_in_system = false;
                if qpath.is_some() {
                    entry.quarantine_path = qpath;
                }
                let name = entry.name.clone();
                let loc = entry.location.clone();
                state.push_event(GuardEvent::structured(
                    "info",
                    "entry_disabled",
                    "Disabled by user",
                    name,
                    None,
                    format!("Removed from {loc}"),
                    Some(params_map([("location", loc)])),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn block_entry(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        let qpath = enforcer::disable_or_quarantine(&entry_clone, &self.paths.quarantine_dir)?;

        {
            let mut state = self.lock_state();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.status = EntryStatus::Blocked;
                entry.present_in_system = false;
                if qpath.is_some() {
                    entry.quarantine_path = qpath;
                }
                let name = entry.name.clone();
                let loc = entry.location.clone();
                state.push_event(GuardEvent::structured(
                    "block",
                    "entry_blocked",
                    "Blocked by user",
                    name,
                    None,
                    format!("Removed from {loc}"),
                    Some(params_map([("location", loc)])),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn delete_entry(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        // Propagate errors: never delete from whitelist.json if removal from Windows failed.
        enforcer::delete_permanently(&entry_clone)?;

        {
            let mut state = self.lock_state();
            state.entries.retain(|e| e.id != id);
            let loc = entry_clone.location.clone();
            state.push_event(GuardEvent::structured(
                "warn",
                "entry_deleted",
                "Deleted permanently",
                entry_clone.name,
                None,
                format!("Entry removed from system, whitelist, and quarantine ({loc})"),
                Some(params_map([("location", loc)])),
            ));
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn accept_tampered(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.lock_state();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.original_command = None;
                entry.original_content_hash = None;
                entry.quarantine_path = None;
                entry.status = EntryStatus::Allowed;
                entry.present_in_system = true;
                let name = entry.name.clone();
                let cmd = entry.command.clone();
                state.push_event(GuardEvent::structured(
                    "info",
                    "tamper_accepted",
                    "Accepted new command",
                    name,
                    None,
                    cmd.clone(),
                    Some(params_map([("command", cmd)])),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn restore_tampered(&self, id: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let mut entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?
        };

        if !entry_clone.source.supports_command_restore() {
            return Err(AppError::new(
                "restore_registry_only",
                "Restoring the original command is supported only for registry entries. For files and tasks, use Accept or Delete.",
            ));
        }

        let original = entry_clone.original_command.clone().ok_or_else(|| {
            AppError::new("original_command_missing", "Original command was not saved")
        })?;
        entry_clone.command = original.clone();

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.lock_state();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.command = original.clone();
                entry.original_command = None;
                entry.original_content_hash = None;
                entry.status = EntryStatus::Allowed;
                entry.present_in_system = true;
                let name = entry.name.clone();
                state.push_event(GuardEvent::structured(
                    "info",
                    "tamper_restored",
                    "Restored original command",
                    name,
                    None,
                    original.clone(),
                    Some(params_map([("command", original)])),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn cleanup_missing_entries(&self) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        {
            let mut state = self.lock_state();
            let before = state.entries.len();
            state
                .entries
                .retain(|e| !(e.status == EntryStatus::Allowed && !e.present_in_system));
            let removed = before.saturating_sub(state.entries.len());
            if removed > 0 {
                state.push_event(GuardEvent::structured(
                    "info",
                    "cleanup_missing",
                    "Missing entries cleaned up",
                    "Whitelist",
                    Some("whitelist"),
                    format!("Removed stale entries: {removed}"),
                    Some(params_map([("count", removed.to_string())])),
                ));
                self.paths.save(&state)?;
            }
        }
        Ok(self.snapshot())
    }

    pub fn open_entry_location(&self, id: &str) -> Result<(), AppError> {
        let (command, location) = {
            let state = self.lock_state();
            let entry = state
                .entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| AppError::new("entry_not_found", "Entry not found"))?;
            (entry.command.clone(), entry.location.clone())
        };
        win_utils::reveal_command_in_explorer(&command, &location)
    }

    pub fn update_settings(&self, mut settings: GuardSettings) -> Result<UiSnapshot, AppError> {
        settings.poll_interval_secs = settings.poll_interval_secs.clamp(1, 60);
        if let Some(code) = settings.language.as_deref() {
            settings.language = Some(i18n::resolve_locale(Some(code)));
        }
        {
            let mut state = self.lock_state();
            state.settings = settings;
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn toggle_self_autostart(&self, enable: bool) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let maybe_scanned = enforcer::set_self_autostart(enable)?;
        let now = Utc::now().to_rfc3339();

        let hkcu_self_id = compute_entry_id(
            &SourceKind::RegistryHkcuRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            enforcer::SELF_AUTORUN_NAME,
        );
        let task_self_id = compute_entry_id(
            &SourceKind::ScheduledTask,
            enforcer::SELF_TASK_LOCATION,
            enforcer::SELF_AUTORUN_NAME,
        );

        {
            let mut state = self.lock_state();
            if let Some(item) = maybe_scanned {
                let id = item.compute_id();
                // Clean up the other variant if we switched between HKCU\Run and ScheduledTask.
                let other_id = if id == hkcu_self_id {
                    &task_self_id
                } else {
                    &hkcu_self_id
                };
                state.entries.retain(|e| e.id != *other_id);

                if let Some(existing) = state.entries.iter_mut().find(|e| e.id == id) {
                    existing.status = EntryStatus::Allowed;
                    existing.command = item.command.clone();
                    existing.present_in_system = true;
                    existing.last_seen = now;
                } else {
                    state.entries.insert(
                        0,
                        build_entry(id, &item, EntryStatus::Allowed, true, None, &now),
                    );
                }

                if item.source == SourceKind::ScheduledTask {
                    state.push_event(GuardEvent::structured(
                        "info",
                        "self_autostart_enabled_task",
                        "AutorunGuard autostart enabled",
                        enforcer::SELF_AUTORUN_NAME,
                        None,
                        "Elevated Task Scheduler entry created and added to whitelist",
                        None,
                    ));
                } else {
                    state.push_event(GuardEvent::structured(
                        "info",
                        "self_autostart_enabled_hkcu",
                        "AutorunGuard autostart enabled",
                        enforcer::SELF_AUTORUN_NAME,
                        None,
                        "Added to HKCU\\Run and automatically whitelisted",
                        None,
                    ));
                }
            } else {
                state
                    .entries
                    .retain(|e| e.id != hkcu_self_id && e.id != task_self_id);
                state.push_event(GuardEvent::structured(
                    "info",
                    "self_autostart_disabled",
                    "AutorunGuard autostart disabled",
                    enforcer::SELF_AUTORUN_NAME,
                    None,
                    "Removed from Windows startup",
                    None,
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn clear_events(&self) -> Result<UiSnapshot, AppError> {
        {
            let mut state = self.lock_state();
            state.events.clear();
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn export_json(&self) -> Result<String, AppError> {
        let state = self.lock_state();
        serde_json::to_string_pretty(&*state).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "export_json_failed",
                format!("Failed to export JSON: {detail}"),
                params_map([("detail", detail)]),
            )
        })
    }

    pub fn start_background_watcher(&self, app_handle: AppHandle) {
        let engine = self.clone();
        tauri::async_runtime::spawn(async move {
            // Immediate full scan on startup inside spawn_blocking so Tokio workers aren't blocked.
            {
                let eng = engine.clone();
                let handle = app_handle.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    eng.scan_and_enforce(true, Some(&handle));
                })
                .await;
            }

            let mut tick: u64 = 0;
            loop {
                let interval = {
                    let s = engine.lock_state();
                    s.settings.poll_interval_secs.clamp(1, 60)
                };
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                tick = tick.wrapping_add(1);

                let should_scan = {
                    let s = engine.lock_state();
                    s.settings.guard_enabled
                };
                if !should_scan {
                    continue;
                }

                // Scan Registry + Startup folders every tick; Scheduled Tasks every 10 ticks
                // (reduces PowerShell/WMI overhead).
                let include_tasks = tick % 10 == 0;
                let engine_for_blocking = engine.clone();
                let handle_for_blocking = app_handle.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    engine_for_blocking.scan_and_enforce(include_tasks, Some(&handle_for_blocking));
                })
                .await;
            }
        });
    }
}

fn build_alert(
    locale: &str,
    prefix: &str,
    level: &str,
    entry_id: String,
    params: &[(&str, &str)],
) -> GuardAlertPayload {
    GuardAlertPayload {
        title: i18n::t_fmt(locale, &format!("{prefix}.title"), params),
        message: i18n::t_fmt(locale, &format!("{prefix}.body"), params),
        level: level.to_string(),
        entry_id,
    }
}

fn short_hash(h: Option<&str>) -> &str {
    match h {
        Some(s) if s.len() >= 10 => &s[..10],
        Some(s) => s,
        None => "—",
    }
}

fn build_entry(
    id: String,
    item: &ScannedEntry,
    status: EntryStatus,
    present_in_system: bool,
    quarantine_path: Option<String>,
    now: &str,
) -> StartupEntry {
    StartupEntry {
        id,
        name: item.name.clone(),
        command: item.command.clone(),
        original_command: None,
        location: item.location.clone(),
        source_label: item.source.label().to_string(),
        source_category: item.source.category().to_string(),
        requires_admin: item.source.requires_admin(),
        can_restore_original: item.source.supports_command_restore(),
        source: item.source.clone(),
        status,
        present_in_system,
        quarantine_path,
        critical_key: detect_critical_key(&item.name, &item.command),
        critical_hint: None,
        critical_badge: None,
        reg_value_type: item.reg_value_type.clone(),
        content_hash: item.content_hash.clone(),
        original_content_hash: None,
        first_seen: now.to_string(),
        last_seen: now.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_entries(
    state: &mut AppStateData,
    scanned: Vec<ScannedEntry>,
    scan_tasks: bool,
    guard_enabled: bool,
    auto_block: bool,
    active_locale: &str,
    now: &str,
    to_enforce: &mut Vec<PendingEnforce>,
    alerts: &mut Vec<GuardAlertPayload>,
) -> bool {
    let mut changed = false;

    let mut scanned_map: HashMap<String, ScannedEntry> = HashMap::new();
    for item in scanned {
        scanned_map.insert(item.compute_id(), item);
    }

    // Mark entries covered by this scan cycle as absent if no longer active.
    for entry in &mut state.entries {
        let covered = scan_tasks || entry.source != SourceKind::ScheduledTask;
        if covered && entry.present_in_system {
            let still_active = scanned_map
                .get(&entry.id)
                .map(|s| s.enabled_in_system)
                .unwrap_or(false);
            if !still_active {
                entry.present_in_system = false;
                changed = true;
            }
        }
    }

    let existing_indices: HashMap<String, usize> = state
        .entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.id.clone(), idx))
        .collect();

    // Collect newly detected entries separately so `state.entries` indices never shift mid-loop.
    let mut new_entries: Vec<StartupEntry> = Vec::new();

    for (id, item) in scanned_map {
        if let Some(&idx) = existing_indices.get(&id) {
            if !item.enabled_in_system {
                continue;
            }
            let status = state.entries[idx].status.clone();
            let old_command = state.entries[idx].command.clone();
            let old_hash = state.entries[idx].content_hash.clone();
            state.entries[idx].last_seen = now.to_string();

            // Backfill metadata for entries migrated from v0.1.0 without triggering false alerts.
            if state.entries[idx].reg_value_type.is_none() && item.reg_value_type.is_some() {
                state.entries[idx].reg_value_type = item.reg_value_type.clone();
                changed = true;
            }
            if state.entries[idx].content_hash.is_none() && item.content_hash.is_some() {
                state.entries[idx].content_hash = item.content_hash.clone();
                changed = true;
            }

            match status {
                EntryStatus::Allowed => {
                    let command_changed = old_command != item.command;
                    let hash_changed = old_hash.is_some()
                        && item.content_hash.is_some()
                        && old_hash != item.content_hash;

                    if command_changed || hash_changed {
                        if command_changed {
                            state.entries[idx].original_command = Some(old_command.clone());
                            state.entries[idx].command = item.command.clone();
                        }
                        if hash_changed {
                            state.entries[idx].original_content_hash = old_hash.clone();
                            state.entries[idx].content_hash = item.content_hash.clone();
                        }
                        if item.reg_value_type.is_some() {
                            state.entries[idx].reg_value_type = item.reg_value_type.clone();
                        }
                        state.entries[idx].status = EntryStatus::Tampered;
                        state.entries[idx].present_in_system = true;
                        changed = true;

                        let (old_val, new_val) = if command_changed {
                            (old_command.clone(), item.command.clone())
                        } else {
                            (
                                short_hash(old_hash.as_deref()).to_string(),
                                short_hash(item.content_hash.as_deref()).to_string(),
                            )
                        };

                        if guard_enabled && auto_block {
                            to_enforce.push(PendingEnforce {
                                entry: state.entries[idx].clone(),
                                reason: EnforceReason::Tampered {
                                    old: old_val,
                                    new: new_val,
                                    is_command: command_changed,
                                },
                            });
                        } else if command_changed {
                            state.push_event(GuardEvent::structured(
                                "warn",
                                "entry_tampered_command",
                                "Whitelisted entry modified",
                                &item.name,
                                None,
                                format!("Was: {old_val} -> Now: {new_val}"),
                                Some(params_map([("old", old_val), ("new", new_val)])),
                            ));
                            alerts.push(build_alert(
                                active_locale,
                                "alert.entry_tampered_command",
                                "block",
                                id,
                                &[("name", &item.name)],
                            ));
                        } else {
                            state.push_event(GuardEvent::structured(
                                "warn",
                                "entry_tampered_file",
                                "Whitelisted file modified",
                                &item.name,
                                None,
                                format!(
                                    "File contents changed (SHA-256: {old_val} -> {new_val})"
                                ),
                                Some(params_map([("old", old_val), ("new", new_val)])),
                            ));
                            alerts.push(build_alert(
                                active_locale,
                                "alert.entry_tampered_file",
                                "block",
                                id,
                                &[("name", &item.name)],
                            ));
                        }
                    } else if !state.entries[idx].present_in_system {
                        state.entries[idx].present_in_system = true;
                        changed = true;
                    }
                }
                EntryStatus::Disabled | EntryStatus::Blocked => {
                    state.entries[idx].command = item.command.clone();
                    if item.content_hash.is_some() {
                        state.entries[idx].content_hash = item.content_hash.clone();
                    }
                    if item.reg_value_type.is_some() {
                        state.entries[idx].reg_value_type = item.reg_value_type.clone();
                    }
                    changed = true;

                    if guard_enabled && auto_block {
                        to_enforce.push(PendingEnforce {
                            entry: state.entries[idx].clone(),
                            reason: EnforceReason::Reappeared {
                                location: item.location.clone(),
                                source_key: item.source.key(),
                            },
                        });
                    } else {
                        state.entries[idx].present_in_system = true;
                    }
                }
                EntryStatus::Pending | EntryStatus::Tampered => {
                    if state.entries[idx].command != item.command {
                        state.entries[idx].command = item.command.clone();
                        changed = true;
                    }
                    if item.content_hash.is_some()
                        && state.entries[idx].content_hash != item.content_hash
                    {
                        state.entries[idx].content_hash = item.content_hash.clone();
                        changed = true;
                    }
                    if !state.entries[idx].present_in_system {
                        state.entries[idx].present_in_system = true;
                        changed = true;
                    }
                }
            }
        } else {
            if !item.enabled_in_system {
                continue;
            }

            changed = true;
            let candidate = build_entry(id.clone(), &item, EntryStatus::Pending, true, None, now);
            new_entries.push(candidate.clone());

            if guard_enabled && auto_block {
                to_enforce.push(PendingEnforce {
                    entry: candidate,
                    reason: EnforceReason::NewEntry {
                        source_key: item.source.key(),
                        source_label: item.source.label(),
                        command: item.command.clone(),
                    },
                });
            } else {
                let source_key = item.source.key();
                let source_label = item.source.label();
                state.push_event(GuardEvent::structured(
                    "warn",
                    "new_detected",
                    "New autorun entry detected",
                    &item.name,
                    None,
                    format!("{source_label} | {}", item.command),
                    Some(params_map([
                        ("source_key", source_key.to_string()),
                        ("source", source_label.to_string()),
                        ("command", item.command.clone()),
                    ])),
                ));
                if guard_enabled {
                    let localized_source = i18n::t(active_locale, &format!("source.{source_key}"));
                    alerts.push(build_alert(
                        active_locale,
                        "alert.new_detected",
                        "warn",
                        id,
                        &[("name", &item.name), ("source", &localized_source)],
                    ));
                }
            }
        }
    }

    if !new_entries.is_empty() {
        state.entries.splice(0..0, new_entries);
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_scanned(source: SourceKind, location: &str, name: &str, command: &str) -> ScannedEntry {
        ScannedEntry {
            name: name.to_string(),
            command: command.to_string(),
            location: location.to_string(),
            source,
            enabled_in_system: true,
            reg_value_type: Some("REG_SZ".to_string()),
            content_hash: None,
        }
    }

    #[test]
    fn new_entry_does_not_shift_existing_indices_or_cause_false_tamper() {
        let initial_ts = "2026-12-19T12:28:00+00:00";
        let scan_ts = "2026-12-19T12:56:59+00:00";

        let ae = make_scanned(
            SourceKind::RegistryHklmRun,
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "launch_ae_remap",
            r"I:\smooth_scroll\launch_ae_remap.bat",
        );
        let java = make_scanned(
            SourceKind::RegistryWow64Run,
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "SunJavaUpdateSched",
            r#""C:\Program Files (x86)\Common Files\Java\Java Update\jusched.exe""#,
        );
        let new_task = make_scanned(
            SourceKind::ScheduledTask,
            r"\GoogleSystem\GoogleUpdater\GoogleUpdaterTaskSystem",
            "GoogleUpdaterTaskSystem",
            r#""C:\Program Files (x86)\Google\GoogleUpdater\updater.exe" --wake --system"#,
        );

        let mut state = AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![
                build_entry(ae.compute_id(), &ae, EntryStatus::Allowed, true, None, initial_ts),
                build_entry(java.compute_id(), &java, EntryStatus::Allowed, true, None, initial_ts),
            ],
            events: Vec::new(),
        };

        // Run multiple times to eliminate HashMap iteration-order luck.
        for run in 0..20 {
            let mut to_enforce = Vec::new();
            let mut alerts = Vec::new();
            let task = make_scanned(
                SourceKind::ScheduledTask,
                &format!(r"\GoogleSystem\GoogleUpdater\Task_{run}"),
                &format!("Task_{run}"),
                r#""C:\Program Files (x86)\Google\GoogleUpdater\updater.exe" --wake"#,
            );

            let changed = reconcile_entries(
                &mut state,
                vec![ae.clone(), java.clone(), task.clone(), new_task.clone()],
                true,
                true,
                true,
                "en",
                scan_ts,
                &mut to_enforce,
                &mut alerts,
            );
            assert!(changed);

            let ae_entry = state
                .entries
                .iter()
                .find(|e| e.name == "launch_ae_remap")
                .expect("launch_ae_remap must remain present");
            assert_eq!(ae_entry.status, EntryStatus::Allowed);
            assert_eq!(ae_entry.command, ae.command);
            assert_eq!(ae_entry.original_command, None);
            assert_eq!(ae_entry.last_seen, scan_ts);

            let java_entry = state
                .entries
                .iter()
                .find(|e| e.name == "SunJavaUpdateSched")
                .expect("SunJavaUpdateSched must remain present");
            assert_eq!(java_entry.status, EntryStatus::Allowed);
            assert_eq!(java_entry.command, java.command);
            assert_eq!(java_entry.original_command, None);
            assert_eq!(java_entry.last_seen, scan_ts);

            assert!(
                !to_enforce
                    .iter()
                    .any(|job| matches!(job.reason, EnforceReason::Tampered { .. })),
                "no false tampering must be queued"
            );
        }
    }
}
