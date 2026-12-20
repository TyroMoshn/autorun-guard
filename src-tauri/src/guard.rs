use crate::enforcer;
use crate::i18n;
use crate::models::{
    compute_entry_id, detect_critical_key, params_map, AppError, AppStateData, EntryStatus,
    GuardAlertPayload, GuardEvent, GuardSettings, ScannedEntry, SourceKind, StartupEntry,
    UiSnapshot, UiStats,
};
use crate::scanner;
use crate::storage::StoragePaths;
use crate::watcher;
use crate::win_utils;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::Notify;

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

type TamperSignature = (String, Option<String>);
type FailedTamperMap = HashMap<String, TamperSignature>;

#[derive(Clone)]
pub struct GuardEngine {
    pub state: Arc<Mutex<AppStateData>>,
    /// Serializes scans and manual enforcer mutations to prevent TOCTOU races.
    pub op_lock: Arc<Mutex<()>>,
    /// Wakes the background loop immediately when settings (interval / enabled) change.
    pub settings_notify: Arc<Notify>,
    /// Suppresses repeated background retries of tampered entries whose enforcement failed
    /// for the same `(command, content_hash)` snapshot.
    failed_tamper_keys: Arc<Mutex<FailedTamperMap>>,
    pub paths: StoragePaths,
}

impl GuardEngine {
    pub fn new() -> Self {
        let paths = StoragePaths::resolve();
        let loaded = paths.load();
        Self {
            state: Arc::new(Mutex::new(loaded)),
            op_lock: Arc::new(Mutex::new(())),
            settings_notify: Arc::new(Notify::new()),
            failed_tamper_keys: Arc::new(Mutex::new(HashMap::new())),
            paths,
        }
    }

    pub fn lock_state(&self) -> MutexGuard<'_, AppStateData> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_op(&self) -> MutexGuard<'_, ()> {
        self.op_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_failed_tampers(&self) -> MutexGuard<'_, FailedTamperMap> {
        self.failed_tamper_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn clear_failed_tamper(&self, id: &str) {
        self.lock_failed_tampers().remove(id);
    }

    fn clear_all_failed_tampers(&self) {
        self.lock_failed_tampers().clear();
    }

    pub fn active_locale(&self) -> String {
        let state = self.lock_state();
        i18n::resolve_locale(state.settings.language.as_deref())
    }

    pub fn snapshot(&self) -> UiSnapshot {
        let (
            initialized,
            settings,
            active_locale,
            entries,
            events,
            stats,
            self_task_active_in_state,
        ) = {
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

            let self_task_active_in_state = state.entries.iter().any(|e| {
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
                    e.source_category = e.source.category().to_string();
                    e.requires_admin = e.source.requires_admin();
                    e.can_restore_original = e.source.supports_command_restore();
                    e
                })
                .collect();

            let stats = UiStats {
                total: state.entries.len(),
                allowed,
                disabled,
                blocked,
                pending,
                tampered,
                missing_allowed,
            };

            (
                state.initialized,
                settings,
                active_locale,
                entries,
                state.events.clone(),
                stats,
                self_task_active_in_state,
            )
        };

        let hkcu_autostart = enforcer::is_self_hkcu_autostart_enabled();
        let self_task_active = if hkcu_autostart {
            false
        } else if settings.scan_scheduled_tasks && initialized {
            self_task_active_in_state
        } else {
            crate::tasks_com::is_task_enabled(enforcer::SELF_TASK_LOCATION)
        };

        UiSnapshot {
            is_admin: win_utils::is_elevated(),
            self_autostart: hkcu_autostart || self_task_active,
            initialized,
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            active_locale,
            settings,
            entries,
            events,
            stats,
        }
    }

    /// Runs a scan and reconciles the live Windows startup state against the whitelist.
    /// Holds `op_lock` across the cycle to prevent races, while never holding `state` mutex
    /// during external I/O or COM calls. Manual calls retry previously failed tampered entries.
    pub fn scan_and_enforce(&self, include_tasks: bool, app_handle: Option<&AppHandle>) {
        self.scan_and_enforce_inner(include_tasks, app_handle, true);
    }

    fn scan_and_enforce_inner(
        &self,
        include_tasks: bool,
        app_handle: Option<&AppHandle>,
        force_retry: bool,
    ) {
        let _op_guard = self.lock_op();

        // Phase 1: Read scan configuration without holding state lock during scanning.
        let scan_tasks = {
            let s = self.lock_state();
            include_tasks && s.settings.scan_scheduled_tasks
        };

        // Phase 2: Perform live system scan (no state lock held).
        let scan_result = scanner::scan_all(scan_tasks);
        let scanned = scan_result.entries;
        let effective_scan_tasks = scan_tasks && scan_result.tasks_scanned;
        let now = Utc::now().to_rfc3339();
        let mut alerts: Vec<GuardAlertPayload> = Vec::new();
        let mut to_enforce: Vec<PendingEnforce> = Vec::new();
        let mut changed = false;

        // Phase 3: Reconcile scanned items against in-memory state and queue enforcer work.
        let mut active_locale = {
            let mut state = self.lock_state();
            let locale = i18n::resolve_locale(state.settings.language.as_deref());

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
                if let Err(save_err) = self.paths.save(&state) {
                    let err_str = save_err.to_string();
                    state.push_event(GuardEvent::structured(
                        "error",
                        "storage_save_error",
                        "Failed to save whitelist.json",
                        "Storage",
                        Some("storage"),
                        format!("Could not persist state: {err_str}"),
                        Some(params_map([("error", err_str)])),
                    ));
                }
                changed = true;
            } else {
                let guard_enabled = state.settings.guard_enabled;
                let auto_block = state.settings.auto_block_new;

                if reconcile_entries(
                    &mut state,
                    scanned,
                    effective_scan_tasks,
                    guard_enabled,
                    auto_block,
                    &locale,
                    &now,
                    &mut to_enforce,
                    &mut alerts,
                ) {
                    changed = true;
                }
            }
            locale
        };

        // Suppress background re-enforcement retries for tampered entries that already failed
        // with the exact same command and content hash (manual scans and new tampering retry).
        if force_retry {
            self.clear_all_failed_tampers();
        } else {
            let mut failed = self.lock_failed_tampers();
            to_enforce.retain(|job| match job.reason {
                EnforceReason::Tampered { .. } => {
                    let current_key = (job.entry.command.clone(), job.entry.content_hash.clone());
                    match failed.get(&job.entry.id) {
                        Some(prev) if prev == &current_key => false,
                        Some(_) => {
                            failed.remove(&job.entry.id);
                            true
                        }
                        None => true,
                    }
                }
                _ => true,
            });
        }

        // Phase 4: Execute enforcer calls WITHOUT holding the state mutex.
        let mut enforce_results = Vec::with_capacity(to_enforce.len());
        for job in to_enforce {
            let res = enforcer::disable_or_quarantine(&job.entry, &self.paths.quarantine_dir);
            enforce_results.push((job, res));
        }

        // Phase 5: Apply enforcer results under state lock and persist once.
        let mut tamper_succeeded: Vec<String> = Vec::new();
        let mut tamper_failed: Vec<(String, (String, Option<String>))> = Vec::new();
        if !enforce_results.is_empty() || changed {
            let mut state = self.lock_state();
            active_locale = i18n::resolve_locale(state.settings.language.as_deref());
            for (job, res) in enforce_results {
                let id = job.entry.id.clone();
                let name = job.entry.name.clone();
                let entry_key = (job.entry.command.clone(), job.entry.content_hash.clone());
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
                        tamper_succeeded.push(id.clone());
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
                        tamper_failed.push((id.clone(), entry_key));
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
                        alerts.push(build_alert(
                            &active_locale,
                            "alert.new_block_failed",
                            "warn",
                            id,
                            &[("name", &name)],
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
                if let Err(save_err) = self.paths.save(&state) {
                    let err_str = save_err.to_string();
                    state.push_event(GuardEvent::structured(
                        "error",
                        "storage_save_error",
                        "Failed to save whitelist.json",
                        "Storage",
                        Some("storage"),
                        format!("Could not persist state: {err_str}"),
                        Some(params_map([("error", err_str)])),
                    ));
                }
            }
        }
        if !tamper_succeeded.is_empty() || !tamper_failed.is_empty() {
            let mut failed = self.lock_failed_tampers();
            for id in tamper_succeeded {
                failed.remove(&id);
            }
            for (id, key) in tamper_failed {
                failed.insert(id, key);
            }
        }

        // Phase 6: Notify UI + send aggregated native Windows toast notification (avoids spam).
        if let Some(app) = app_handle {
            if changed {
                let _ = app.emit("state-updated", ());
            }

            if alerts.len() == 1 {
                let alert = alerts.into_iter().next().unwrap();
                let _ = app
                    .notification()
                    .builder()
                    .title(&alert.title)
                    .body(&alert.message)
                    .show();
                let _ = app.emit("guard-alert", alert);
            } else if alerts.len() > 1 {
                let count_str = alerts.len().to_string();
                let has_block = alerts.iter().any(|a| a.level == "block");
                let level = if has_block { "block" } else { "warn" };
                let summary = GuardAlertPayload {
                    title: i18n::t_fmt(
                        &active_locale,
                        "alert.batch_summary.title",
                        &[("count", &count_str)],
                    ),
                    message: i18n::t_fmt(
                        &active_locale,
                        "alert.batch_summary.body",
                        &[("count", &count_str)],
                    ),
                    level: level.to_string(),
                    entry_id: String::new(),
                };
                let _ = app
                    .notification()
                    .builder()
                    .title(&summary.title)
                    .body(&summary.message)
                    .show();
                let _ = app.emit("guard-alert", summary);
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

        enforcer::enable_or_restore(&entry_clone, &self.paths.quarantine_dir)?;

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
        self.clear_failed_tamper(id);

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
        self.clear_failed_tamper(id);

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
        self.clear_failed_tamper(id);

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
        enforcer::delete_permanently(&entry_clone, &self.paths.quarantine_dir)?;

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
        self.clear_failed_tamper(id);

        Ok(self.snapshot())
    }

    /// Executes a bulk action (`allow`, `disable`, `block`, or `delete`) across multiple entry IDs,
    /// persisting state once at the end.
    pub fn bulk_action(&self, ids: Vec<String>, action: &str) -> Result<UiSnapshot, AppError> {
        if !matches!(action, "allow" | "disable" | "block" | "delete") {
            return Err(AppError::with_params(
                "internal_error",
                format!("Unknown bulk action: {action}"),
                params_map([("detail", action.to_string())]),
            ));
        }

        let _op_guard = self.lock_op();
        let mut seen = HashSet::new();
        let unique_ids: Vec<String> = ids
            .into_iter()
            .filter(|id| seen.insert(id.clone()))
            .collect();

        let targets: Vec<StartupEntry> = {
            let state = self.lock_state();
            unique_ids
                .iter()
                .filter_map(|id| state.entries.iter().find(|e| e.id == *id).cloned())
                .collect()
        };

        let mut last_err: Option<AppError> = None;
        let mut applied_count = 0usize;
        let mut failed_count = 0usize;

        for entry_clone in targets {
            let id = entry_clone.id.clone();
            match action {
                "allow" => {
                    match enforcer::enable_or_restore(&entry_clone, &self.paths.quarantine_dir) {
                        Ok(()) => {
                            let mut state = self.lock_state();
                            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                                entry.status = EntryStatus::Allowed;
                                entry.present_in_system = true;
                                entry.original_command = None;
                                entry.original_content_hash = None;
                                entry.quarantine_path = None;
                                entry.last_seen = Utc::now().to_rfc3339();
                            }
                            drop(state);
                            self.clear_failed_tamper(&id);
                            applied_count += 1;
                        }
                        Err(e) => {
                            failed_count += 1;
                            last_err = Some(e);
                        }
                    }
                }
                "disable" | "block" => {
                    let target_status = if action == "block" {
                        EntryStatus::Blocked
                    } else {
                        EntryStatus::Disabled
                    };
                    match enforcer::disable_or_quarantine(&entry_clone, &self.paths.quarantine_dir)
                    {
                        Ok(qpath) => {
                            let mut state = self.lock_state();
                            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                                entry.status = target_status;
                                entry.present_in_system = false;
                                if qpath.is_some() {
                                    entry.quarantine_path = qpath;
                                }
                            }
                            drop(state);
                            self.clear_failed_tamper(&id);
                            applied_count += 1;
                        }
                        Err(e) => {
                            failed_count += 1;
                            last_err = Some(e);
                        }
                    }
                }
                "delete" => {
                    match enforcer::delete_permanently(&entry_clone, &self.paths.quarantine_dir) {
                        Ok(()) => {
                            let mut state = self.lock_state();
                            state.entries.retain(|e| e.id != id);
                            drop(state);
                            self.clear_failed_tamper(&id);
                            applied_count += 1;
                        }
                        Err(e) => {
                            failed_count += 1;
                            last_err = Some(e);
                        }
                    }
                }
                _ => unreachable!("action validated upfront"),
            }
        }

        if applied_count > 0 {
            let mut state = self.lock_state();
            let kind = match action {
                "allow" => "bulk_allowed",
                "disable" => "bulk_disabled",
                "block" => "bulk_blocked",
                _ => "bulk_deleted",
            };
            let level = match action {
                "delete" => "warn",
                "block" => "block",
                _ => "info",
            };
            state.push_event(GuardEvent::structured(
                level,
                kind,
                format!("Bulk {action}"),
                "Whitelist",
                Some("whitelist"),
                format!("Entries updated: {applied_count}"),
                Some(params_map([("count", applied_count.to_string())])),
            ));
            self.paths.save(&state)?;
        }

        if let Some(err) = last_err {
            if applied_count == 0 {
                return Err(err);
            }
            let detail = format!(
                "{applied_count} succeeded, {failed_count} failed. Last error: {}",
                err.message
            );
            return Err(AppError::with_params(
                "internal_error",
                detail.clone(),
                params_map([("detail", detail)]),
            ));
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

        enforcer::enable_or_restore(&entry_clone, &self.paths.quarantine_dir)?;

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
        self.clear_failed_tamper(id);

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

        enforcer::enable_or_restore(&entry_clone, &self.paths.quarantine_dir)?;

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
        self.clear_failed_tamper(id);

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
        if let Some(ref theme) = settings.theme {
            if !matches!(theme.as_str(), "system" | "dark" | "light") {
                settings.theme = Some("system".to_string());
            }
        }
        let should_notify = {
            let mut state = self.lock_state();
            let prev = &state.settings;
            let scan_changed = prev.guard_enabled != settings.guard_enabled
                || prev.auto_block_new != settings.auto_block_new
                || prev.poll_interval_secs != settings.poll_interval_secs
                || prev.scan_scheduled_tasks != settings.scan_scheduled_tasks;
            state.settings = settings;
            self.paths.save(&state)?;
            scan_changed
        };
        if should_notify {
            // Wake the background loop immediately so new scan/guard settings take effect now.
            self.settings_notify.notify_one();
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

    pub fn import_json(&self, raw_json: &str) -> Result<UiSnapshot, AppError> {
        let _op_guard = self.lock_op();
        let mut imported: AppStateData = serde_json::from_str(raw_json).map_err(|e| {
            let detail = e.to_string();
            AppError::with_params(
                "import_json_failed",
                format!("Invalid whitelist JSON: {detail}"),
                params_map([("detail", detail)]),
            )
        })?;

        let mut seen_ids = HashSet::new();
        let mut validated_entries = Vec::with_capacity(imported.entries.len());
        for mut entry in imported.entries {
            if !enforcer::is_safe_id(&entry.id) {
                let detail = format!("Invalid or unsafe entry id in import: '{}'", entry.id);
                return Err(AppError::with_params(
                    "internal_error",
                    detail.clone(),
                    params_map([("detail", detail)]),
                ));
            }
            if matches!(
                entry.source,
                SourceKind::StartupFolderUser | SourceKind::StartupFolderAllUsers
            ) && !enforcer::is_startup_location_allowed(&entry.source, &entry.location)
            {
                let detail = format!(
                    "Invalid startup folder location in import: '{}'",
                    entry.location
                );
                return Err(AppError::with_params(
                    "internal_error",
                    detail.clone(),
                    params_map([("detail", detail)]),
                ));
            }
            if let Some(ref qpath) = entry.quarantine_path {
                if !enforcer::is_quarantine_path_allowed(qpath, &self.paths.quarantine_dir) {
                    let detail = format!(
                        "Invalid quarantine path outside quarantine directory in import: '{qpath}'"
                    );
                    return Err(AppError::with_params(
                        "internal_error",
                        detail.clone(),
                        params_map([("detail", detail)]),
                    ));
                }
            }
            if !seen_ids.insert(entry.id.clone()) {
                continue;
            }
            entry.can_restore_original = entry.source.supports_command_restore();
            entry.source_label = entry.source.label().to_string();
            entry.source_category = entry.source.category().to_string();
            entry.requires_admin = entry.source.requires_admin();
            entry.critical_badge = None;
            entry.critical_hint = None;
            if entry.critical_key.is_none() {
                entry.critical_key = detect_critical_key(&entry.name, &entry.command);
            }
            validated_entries.push(entry);
        }
        imported.entries = validated_entries;
        imported.settings.poll_interval_secs = imported.settings.poll_interval_secs.clamp(1, 60);
        if let Some(code) = imported.settings.language.as_deref() {
            imported.settings.language = Some(i18n::resolve_locale(Some(code)));
        }
        if let Some(ref theme) = imported.settings.theme {
            if !matches!(theme.as_str(), "system" | "dark" | "light") {
                imported.settings.theme = Some("system".to_string());
            }
        }
        imported.initialized = true;
        let count = imported.entries.len();

        imported.push_event(GuardEvent::structured(
            "info",
            "import_whitelist",
            "Whitelist imported",
            "Whitelist",
            Some("whitelist"),
            format!("Imported {count} entries from JSON"),
            Some(params_map([("count", count.to_string())])),
        ));

        {
            let mut state = self.lock_state();
            *state = imported;
            self.paths.save(&state)?;
        }
        self.settings_notify.notify_one();
        Ok(self.snapshot())
    }

    pub fn start_background_watcher(&self, app_handle: AppHandle) {
        let engine = self.clone();
        let os_change_notify = Arc::new(Notify::new());
        watcher::spawn_os_watcher(os_change_notify.clone());

        tauri::async_runtime::spawn(async move {
            // Immediate full scan on startup inside spawn_blocking so Tokio workers aren't blocked.
            {
                let eng = engine.clone();
                let handle = app_handle.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    eng.scan_and_enforce_inner(true, Some(&handle), false);
                })
                .await;
            }

            let mut tick: u64 = 0;
            loop {
                let interval = {
                    let s = engine.lock_state();
                    s.settings.poll_interval_secs.clamp(1, 60)
                };

                let mut triggered_by_os = false;
                let mut triggered_by_settings = false;

                tokio::select! {
                    _ = os_change_notify.notified() => {
                        triggered_by_os = true;
                    }
                    _ = engine.settings_notify.notified() => {
                        triggered_by_settings = true;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(interval)) => {
                        tick = tick.wrapping_add(1);
                    }
                }

                let should_scan = {
                    let s = engine.lock_state();
                    s.settings.guard_enabled
                };
                if !should_scan {
                    continue;
                }

                // Event-driven OS wakeup scans Registry + Startup folders immediately;
                // periodic fallback also refreshes Scheduled Tasks via native COM every 6 ticks
                // (or immediately when settings are re-enabled).
                let include_tasks =
                    triggered_by_settings || (!triggered_by_os && tick.is_multiple_of(6));

                let engine_for_blocking = engine.clone();
                let handle_for_blocking = app_handle.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    engine_for_blocking.scan_and_enforce_inner(
                        include_tasks,
                        Some(&handle_for_blocking),
                        false,
                    );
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
        Some(s) => match s.char_indices().nth(10) {
            Some((idx, _)) => &s[..idx],
            None => s,
        },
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
                        // Transition to Pending so the UI never shows a live entry as "Disabled".
                        state.entries[idx].status = EntryStatus::Pending;
                        state.entries[idx].present_in_system = true;
                        let source_key = item.source.key();
                        state.push_event(GuardEvent::structured(
                            "warn",
                            "repeat_detected",
                            "Disabled entry re-appeared",
                            &item.name,
                            None,
                            format!("Location: {}", item.location),
                            Some(params_map([("location", item.location.clone())])),
                        ));
                        if guard_enabled {
                            let localized_source =
                                i18n::t(active_locale, &format!("source.{source_key}"));
                            alerts.push(build_alert(
                                active_locale,
                                "alert.repeat_detected",
                                "warn",
                                id,
                                &[("name", &item.name), ("source", &localized_source)],
                            ));
                        }
                    }
                }
                EntryStatus::Pending => {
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
                EntryStatus::Tampered => {
                    let command_changed = old_command != item.command;
                    let hash_changed = old_hash.is_some()
                        && item.content_hash.is_some()
                        && old_hash != item.content_hash;

                    if command_changed {
                        state.entries[idx].command = item.command.clone();
                        changed = true;
                    }
                    if item.content_hash.is_some()
                        && state.entries[idx].content_hash != item.content_hash
                    {
                        state.entries[idx].content_hash = item.content_hash.clone();
                        changed = true;
                    }
                    if item.reg_value_type.is_some()
                        && state.entries[idx].reg_value_type != item.reg_value_type
                    {
                        state.entries[idx].reg_value_type = item.reg_value_type.clone();
                        changed = true;
                    }
                    if !state.entries[idx].present_in_system {
                        state.entries[idx].present_in_system = true;
                        changed = true;
                    }

                    let can_enforce_now =
                        !state.entries[idx].source.requires_admin() || win_utils::is_elevated();

                    if guard_enabled && auto_block && (command_changed || hash_changed || can_enforce_now) {
                        let is_cmd = command_changed || state.entries[idx].original_command.is_some();
                        let (old_val, new_val) = if is_cmd {
                            (
                                state.entries[idx]
                                    .original_command
                                    .clone()
                                    .unwrap_or_else(|| old_command.clone()),
                                item.command.clone(),
                            )
                        } else {
                            (
                                short_hash(
                                    state.entries[idx]
                                        .original_content_hash
                                        .as_deref()
                                        .or(old_hash.as_deref()),
                                )
                                .to_string(),
                                short_hash(item.content_hash.as_deref()).to_string(),
                            )
                        };
                        to_enforce.push(PendingEnforce {
                            entry: state.entries[idx].clone(),
                            reason: EnforceReason::Tampered {
                                old: old_val,
                                new: new_val,
                                is_command: is_cmd,
                            },
                        });
                    } else if command_changed || hash_changed {
                        let (old_val, new_val) = if command_changed {
                            (old_command.clone(), item.command.clone())
                        } else {
                            (
                                short_hash(old_hash.as_deref()).to_string(),
                                short_hash(item.content_hash.as_deref()).to_string(),
                            )
                        };
                        if command_changed {
                            state.push_event(GuardEvent::structured(
                                "warn",
                                "entry_tampered_command",
                                "Whitelisted entry modified",
                                &item.name,
                                None,
                                format!("Was: {old_val} -> Now: {new_val}"),
                                Some(params_map([("old", old_val), ("new", new_val)])),
                            ));
                            if guard_enabled {
                                alerts.push(build_alert(
                                    active_locale,
                                    "alert.entry_tampered_command",
                                    "block",
                                    id,
                                    &[("name", &item.name)],
                                ));
                            }
                        } else {
                            state.push_event(GuardEvent::structured(
                                "warn",
                                "entry_tampered_file",
                                "Whitelisted file modified",
                                &item.name,
                                None,
                                format!("File contents changed (SHA-256: {old_val} -> {new_val})"),
                                Some(params_map([("old", old_val), ("new", new_val)])),
                            ));
                            if guard_enabled {
                                alerts.push(build_alert(
                                    active_locale,
                                    "alert.entry_tampered_file",
                                    "block",
                                    id,
                                    &[("name", &item.name)],
                                ));
                            }
                        }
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
                build_entry(
                    ae.compute_id(),
                    &ae,
                    EntryStatus::Allowed,
                    true,
                    None,
                    initial_ts,
                ),
                build_entry(
                    java.compute_id(),
                    &java,
                    EntryStatus::Allowed,
                    true,
                    None,
                    initial_ts,
                ),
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

    #[test]
    fn disabled_entry_reappearing_without_autoblock_transitions_to_pending() {
        let initial_ts = "2026-12-19T12:00:00+00:00";
        let scan_ts = "2026-12-19T12:05:00+00:00";

        let discord = make_scanned(
            SourceKind::RegistryHkcuRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "Discord",
            r#""C:\Discord\Update.exe""#,
        );

        let mut state = AppStateData {
            initialized: true,
            settings: GuardSettings {
                auto_block_new: false,
                ..GuardSettings::default()
            },
            entries: vec![build_entry(
                discord.compute_id(),
                &discord,
                EntryStatus::Disabled,
                false,
                None,
                initial_ts,
            )],
            events: Vec::new(),
        };

        let mut to_enforce = Vec::new();
        let mut alerts = Vec::new();

        let changed = reconcile_entries(
            &mut state,
            vec![discord],
            false,
            true,
            false,
            "en",
            scan_ts,
            &mut to_enforce,
            &mut alerts,
        );

        assert!(changed);
        assert!(to_enforce.is_empty());
        assert_eq!(state.entries[0].status, EntryStatus::Pending);
        assert!(state.entries[0].present_in_system);
        assert_eq!(alerts.len(), 1);
    }

    fn make_test_engine() -> GuardEngine {
        let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "autorun-guard-test-{}-{nonce}",
            std::process::id()
        ));
        let quarantine_dir = dir.join("quarantine");
        std::fs::create_dir_all(&quarantine_dir).unwrap();
        let paths = StoragePaths {
            state_file: dir.join("whitelist.json"),
            quarantine_dir,
            data_dir: dir,
        };
        GuardEngine {
            state: Arc::new(Mutex::new(AppStateData::default())),
            op_lock: Arc::new(Mutex::new(())),
            settings_notify: Arc::new(Notify::new()),
            failed_tamper_keys: Arc::new(Mutex::new(HashMap::new())),
            paths,
        }
    }

    #[test]
    fn bulk_action_rejects_unknown_action_with_empty_ids() {
        let engine = make_test_engine();
        let err = engine.bulk_action(vec![], "explode").unwrap_err();
        assert_eq!(err.code, "internal_error");
        let _ = std::fs::remove_dir_all(&engine.paths.data_dir);
    }

    #[test]
    fn import_json_rejects_path_traversal_and_unsafe_paths() {
        let engine = make_test_engine();
        let base_entry = {
            let s = make_scanned(
                SourceKind::RegistryHkcuRun,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "TestApp",
                r"C:\Test\app.exe",
            );
            build_entry(
                "safe_id-1".to_string(),
                &s,
                EntryStatus::Allowed,
                true,
                None,
                "2026-12-19T12:00:00+00:00",
            )
        };

        // Unsafe entry ID containing path traversal.
        let mut bad_id = base_entry.clone();
        bad_id.id = r"..\..\evil".to_string();
        let payload = serde_json::to_string(&AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![bad_id],
            events: Vec::new(),
        })
        .unwrap();
        assert!(engine.import_json(&payload).is_err());

        // Quarantine path escaping quarantine directory.
        let mut bad_q = base_entry.clone();
        bad_q.quarantine_path = Some(r"C:\Windows\System32\notepad.exe".to_string());
        let payload_q = serde_json::to_string(&AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![bad_q],
            events: Vec::new(),
        })
        .unwrap();
        assert!(engine.import_json(&payload_q).is_err());

        // Startup folder entry pointing outside real Startup folder.
        let mut bad_startup = base_entry.clone();
        bad_startup.source = SourceKind::StartupFolderUser;
        bad_startup.location = r"C:\Windows\System32\cmd.exe".to_string();
        let payload_s = serde_json::to_string(&AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![bad_startup],
            events: Vec::new(),
        })
        .unwrap();
        assert!(engine.import_json(&payload_s).is_err());

        // Valid payload with duplicate IDs and out-of-range settings is deduped & normalized.
        let valid_payload = serde_json::to_string(&AppStateData {
            initialized: false,
            settings: GuardSettings {
                poll_interval_secs: 999,
                theme: Some("neon".to_string()),
                ..GuardSettings::default()
            },
            entries: vec![base_entry.clone(), base_entry],
            events: Vec::new(),
        })
        .unwrap();
        let snap = engine.import_json(&valid_payload).unwrap();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.settings.poll_interval_secs, 60);
        assert_eq!(snap.settings.theme.as_deref(), Some("system"));

        let _ = std::fs::remove_dir_all(&engine.paths.data_dir);
    }

    #[test]
    fn tampered_entry_still_present_is_reenforced_and_logs_repeated_changes() {
        let initial_ts = "2026-12-19T12:00:00+00:00";
        let scan_ts = "2026-12-19T12:10:00+00:00";

        let app_v2 = make_scanned(
            SourceKind::RegistryHkcuRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "MyApp",
            r"C:\Evil\payload2.exe",
        );

        let mut existing = build_entry(
            app_v2.compute_id(),
            &make_scanned(
                SourceKind::RegistryHkcuRun,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "MyApp",
                r"C:\Evil\payload1.exe",
            ),
            EntryStatus::Tampered,
            true,
            None,
            initial_ts,
        );
        existing.original_command = Some(r"C:\Legit\app.exe".to_string());

        // Case A: auto_block enabled -> queues enforcement for HKCU tampered entry.
        let mut state_a = AppStateData {
            initialized: true,
            settings: GuardSettings::default(),
            entries: vec![existing.clone()],
            events: Vec::new(),
        };
        let mut to_enforce = Vec::new();
        let mut alerts = Vec::new();
        reconcile_entries(
            &mut state_a,
            vec![app_v2.clone()],
            false,
            true,
            true,
            "en",
            scan_ts,
            &mut to_enforce,
            &mut alerts,
        );
        assert_eq!(to_enforce.len(), 1);
        assert!(matches!(
            to_enforce[0].reason,
            EnforceReason::Tampered {
                is_command: true,
                ..
            }
        ));

        // Case B: auto_block disabled -> repeated command change logs an event and alert.
        let mut state_b = AppStateData {
            initialized: true,
            settings: GuardSettings {
                auto_block_new: false,
                ..GuardSettings::default()
            },
            entries: vec![existing],
            events: Vec::new(),
        };
        let mut to_enforce_b = Vec::new();
        let mut alerts_b = Vec::new();
        reconcile_entries(
            &mut state_b,
            vec![app_v2],
            false,
            true,
            false,
            "en",
            scan_ts,
            &mut to_enforce_b,
            &mut alerts_b,
        );
        assert!(to_enforce_b.is_empty());
        assert_eq!(state_b.events.len(), 1);
        assert_eq!(
            state_b.events[0].kind.as_deref(),
            Some("entry_tampered_command")
        );
        assert_eq!(alerts_b.len(), 1);
    }

    #[test]
    fn short_hash_is_utf8_safe() {
        assert_eq!(short_hash(None), "—");
        assert_eq!(short_hash(Some("abcdef")), "abcdef");
        assert_eq!(short_hash(Some("0123456789abcdef")), "0123456789");
        assert_eq!(short_hash(Some("абвгдежзийкл")), "абвгдежзий");
        assert_eq!(
            short_hash(Some("🚀🔥✨🎉🎊🎯🎲🎮🎸🎹🎤")),
            "🚀🔥✨🎉🎊🎯🎲🎮🎸🎹"
        );
    }
}
