use crate::enforcer;
use crate::models::{
    compute_entry_id, detect_critical_hint, AppStateData, EntryStatus, GuardAlertPayload,
    GuardEvent, GuardSettings, ScannedEntry, SourceKind, StartupEntry, UiSnapshot, UiStats,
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
        summary: String,
    },
    Reappeared {
        location: String,
        source_label: &'static str,
    },
    NewEntry {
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

        UiSnapshot {
            is_admin: win_utils::is_elevated(),
            self_autostart: enforcer::is_self_hkcu_autostart_enabled() || self_task_active,
            initialized: state.initialized,
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            settings: state.settings.clone(),
            entries: state.entries.clone(),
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
                state.push_event(GuardEvent::new(
                    "info",
                    "Инициализация Whitelist",
                    "Система",
                    format!(
                        "Базовый снимок создан: {} активных записей добавлено в белый список",
                        active_count
                    ),
                ));
                let _ = self.paths.save(&state);
                changed = true;
            } else {
                let guard_enabled = state.settings.guard_enabled;
                let auto_block = state.settings.auto_block_new;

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

                for (id, item) in scanned_map {
                    if let Some(&idx) = existing_indices.get(&id) {
                        if !item.enabled_in_system {
                            continue;
                        }
                        let status = state.entries[idx].status.clone();
                        let old_command = state.entries[idx].command.clone();
                        let old_hash = state.entries[idx].content_hash.clone();
                        state.entries[idx].last_seen = now.clone();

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
                                        state.entries[idx].original_command =
                                            Some(old_command.clone());
                                        state.entries[idx].command = item.command.clone();
                                    }
                                    if hash_changed {
                                        state.entries[idx].original_content_hash = old_hash.clone();
                                        state.entries[idx].content_hash = item.content_hash.clone();
                                    }
                                    if item.reg_value_type.is_some() {
                                        state.entries[idx].reg_value_type =
                                            item.reg_value_type.clone();
                                    }
                                    state.entries[idx].status = EntryStatus::Tampered;
                                    state.entries[idx].present_in_system = true;
                                    changed = true;

                                    let summary = if command_changed {
                                        format!("Было: {} -> Стало: {}", old_command, item.command)
                                    } else {
                                        format!(
                                            "Содержимое файла изменено (SHA-256: {} -> {})",
                                            short_hash(old_hash.as_deref()),
                                            short_hash(item.content_hash.as_deref())
                                        )
                                    };

                                    if guard_enabled && auto_block {
                                        to_enforce.push(PendingEnforce {
                                            entry: state.entries[idx].clone(),
                                            reason: EnforceReason::Tampered { summary },
                                        });
                                    } else {
                                        state.push_event(GuardEvent::new(
                                            "warn",
                                            "Изменена запись в Whitelist",
                                            &item.name,
                                            summary,
                                        ));
                                        alerts.push(GuardAlertPayload {
                                            title: format!("Изменена запись: {}", item.name),
                                            message: if command_changed {
                                                "Команда запуска в Whitelist была изменена извне."
                                                    .to_string()
                                            } else {
                                                "Содержимое файла автозагрузки было изменено извне."
                                                    .to_string()
                                            },
                                            level: "block".to_string(),
                                            entry_id: id,
                                        });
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
                                            source_label: item.source.label(),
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
                        let candidate = build_entry(
                            id.clone(),
                            &item,
                            EntryStatus::Pending,
                            true,
                            None,
                            &now,
                        );
                        state.entries.insert(0, candidate.clone());

                        if guard_enabled && auto_block {
                            to_enforce.push(PendingEnforce {
                                entry: candidate,
                                reason: EnforceReason::NewEntry {
                                    source_label: item.source.label(),
                                    command: item.command.clone(),
                                },
                            });
                        } else {
                            state.push_event(GuardEvent::new(
                                "warn",
                                "Обнаружен новый автозапуск",
                                &item.name,
                                format!("{} | {}", item.source.label(), item.command),
                            ));
                            if guard_enabled {
                                alerts.push(GuardAlertPayload {
                                    title: format!("Новый автозапуск: {}", item.name),
                                    message: format!(
                                        "Добавлен в {} (автоблокировка отключена).",
                                        item.source.label()
                                    ),
                                    level: "warn".to_string(),
                                    entry_id: id,
                                });
                            }
                        }
                    }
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
            for (job, res) in enforce_results {
                let id = job.entry.id.clone();
                let name = job.entry.name.clone();
                let entry_opt = state.entries.iter_mut().find(|e| e.id == id);

                match (job.reason, res) {
                    (EnforceReason::Tampered { summary }, Ok(qpath)) => {
                        if let Some(entry) = entry_opt {
                            entry.present_in_system = false;
                            if qpath.is_some() {
                                entry.quarantine_path = qpath;
                            }
                        }
                        state.push_event(GuardEvent::new(
                            "block",
                            "Подмена заблокирована",
                            &name,
                            summary,
                        ));
                        alerts.push(GuardAlertPayload {
                            title: format!("Подмена заблокирована: {}", name),
                            message: "Изменённая запись из Whitelist остановлена.".to_string(),
                            level: "block".to_string(),
                            entry_id: id,
                        });
                    }
                    (EnforceReason::Tampered { .. }, Err(err)) => {
                        state.push_event(GuardEvent::new(
                            "error",
                            "Подмена (ошибка блокировки)",
                            &name,
                            err,
                        ));
                        alerts.push(GuardAlertPayload {
                            title: format!("Подмена (нужны права): {}", name),
                            message: "Не удалось автоматически заблокировать изменённую запись."
                                .to_string(),
                            level: "block".to_string(),
                            entry_id: id,
                        });
                    }
                    (
                        EnforceReason::Reappeared {
                            location,
                            source_label,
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
                        state.push_event(GuardEvent::new(
                            "block",
                            "Повторная попытка заблокирована",
                            &name,
                            format!("Источник: {}", location),
                        ));
                        alerts.push(GuardAlertPayload {
                            title: format!("Заблокирован повтор: {}", name),
                            message: format!(
                                "Отключённая программа снова прописалась в {}",
                                source_label
                            ),
                            level: "block".to_string(),
                            entry_id: id,
                        });
                    }
                    (EnforceReason::Reappeared { .. }, Err(err)) => {
                        if let Some(entry) = entry_opt {
                            entry.status = EntryStatus::Pending;
                            entry.present_in_system = true;
                        }
                        state.push_event(GuardEvent::new(
                            "error",
                            "Не удалось заблокировать повтор",
                            &name,
                            err,
                        ));
                    }
                    (
                        EnforceReason::NewEntry {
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
                        state.push_event(GuardEvent::new(
                            "block",
                            "Заблокирован новый автозапуск",
                            &name,
                            format!("{} | {}", source_label, command),
                        ));
                        alerts.push(GuardAlertPayload {
                            title: format!("Заблокирован: {}", name),
                            message: format!("Попытка прописаться в {} остановлена.", source_label),
                            level: "block".to_string(),
                            entry_id: id,
                        });
                    }
                    (EnforceReason::NewEntry { .. }, Err(err)) => {
                        state.push_event(GuardEvent::new(
                            "error",
                            "Новый автозапуск (ошибка блокировки)",
                            &name,
                            err,
                        ));
                        alerts.push(GuardAlertPayload {
                            title: format!("Требуется действие: {}", name),
                            message:
                                "Обнаружен новый автозапуск, но не хватило прав для автоблокировки."
                                    .to_string(),
                            level: "warn".to_string(),
                            entry_id: id,
                        });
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

    pub fn allow_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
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
                state.push_event(GuardEvent::new(
                    "info",
                    "Разрешено (Whitelist)",
                    &name,
                    format!("Восстановлено в {}", loc),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn disable_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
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
                state.push_event(GuardEvent::new(
                    "info",
                    "Отключено пользователем",
                    &name,
                    format!("Убрано из {}", loc),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn block_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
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
                state.push_event(GuardEvent::new(
                    "block",
                    "Заблокировано пользователем",
                    &name,
                    format!("Убрано из {}", loc),
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn delete_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        // Propagate errors: never delete from whitelist.json if removal from Windows failed.
        enforcer::delete_permanently(&entry_clone)?;

        {
            let mut state = self.lock_state();
            state.entries.retain(|e| e.id != id);
            state.push_event(GuardEvent::new(
                "warn",
                "Удалено навсегда",
                &entry_clone.name,
                format!(
                    "Запись удалена из системы, списка и карантина ({})",
                    entry_clone.location
                ),
            ));
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn accept_tampered(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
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
                state.push_event(GuardEvent::new(
                    "info",
                    "Принята новая команда",
                    &name,
                    cmd,
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn restore_tampered(&self, id: &str) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        let mut entry_clone = {
            let state = self.lock_state();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        if !entry_clone.source.supports_command_restore() {
            return Err(
                "Откат оригинала поддерживается только для записей реестра. Для файлов и задач используйте «Принять новое» или «Удалить»."
                    .to_string(),
            );
        }

        let original = entry_clone
            .original_command
            .clone()
            .ok_or_else(|| "Оригинальная команда не сохранена".to_string())?;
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
                state.push_event(GuardEvent::new(
                    "info",
                    "Восстановлена оригинальная команда",
                    &name,
                    original,
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn cleanup_missing_entries(&self) -> Result<UiSnapshot, String> {
        let _op_guard = self.lock_op();
        {
            let mut state = self.lock_state();
            let before = state.entries.len();
            state
                .entries
                .retain(|e| !(e.status == EntryStatus::Allowed && !e.present_in_system));
            let removed = before.saturating_sub(state.entries.len());
            if removed > 0 {
                state.push_event(GuardEvent::new(
                    "info",
                    "Очистка отсутствующих записей",
                    "Whitelist",
                    format!("Удалено устаревших записей: {}", removed),
                ));
                self.paths.save(&state)?;
            }
        }
        Ok(self.snapshot())
    }

    pub fn open_entry_location(&self, id: &str) -> Result<(), String> {
        let (command, location) = {
            let state = self.lock_state();
            let entry = state
                .entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| "Запись не найдена".to_string())?;
            (entry.command.clone(), entry.location.clone())
        };
        win_utils::reveal_command_in_explorer(&command, &location)
    }

    pub fn update_settings(&self, mut settings: GuardSettings) -> Result<UiSnapshot, String> {
        settings.poll_interval_secs = settings.poll_interval_secs.clamp(1, 60);
        {
            let mut state = self.lock_state();
            state.settings = settings;
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn toggle_self_autostart(&self, enable: bool) -> Result<UiSnapshot, String> {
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

                let details = if item.source == SourceKind::ScheduledTask {
                    "Создана задача планировщика (с правами администратора) и внесена в Whitelist"
                } else {
                    "Добавлен в HKCU\\Run и автоматически внесён в Whitelist"
                };
                state.push_event(GuardEvent::new(
                    "info",
                    "Автозапуск AutorunGuard включён",
                    enforcer::SELF_AUTORUN_NAME,
                    details,
                ));
            } else {
                state
                    .entries
                    .retain(|e| e.id != hkcu_self_id && e.id != task_self_id);
                state.push_event(GuardEvent::new(
                    "info",
                    "Автозапуск AutorunGuard отключён",
                    enforcer::SELF_AUTORUN_NAME,
                    "Удалён из автозапуска Windows",
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn clear_events(&self) -> Result<UiSnapshot, String> {
        {
            let mut state = self.lock_state();
            state.events.clear();
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn export_json(&self) -> Result<String, String> {
        let state = self.lock_state();
        serde_json::to_string_pretty(&*state)
            .map_err(|e| format!("Ошибка экспорта JSON: {e}"))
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
    let (critical_badge, critical_hint) = match detect_critical_hint(&item.name, &item.command) {
        Some((badge, hint)) => (Some(badge), Some(hint)),
        None => (None, None),
    };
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
        critical_hint,
        critical_badge,
        reg_value_type: item.reg_value_type.clone(),
        content_hash: item.content_hash.clone(),
        original_content_hash: None,
        first_seen: now.to_string(),
        last_seen: now.to_string(),
    }
}
