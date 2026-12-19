use crate::enforcer;
use crate::models::{
    detect_critical_hint, AppStateData, EntryStatus, GuardAlertPayload, GuardEvent, GuardSettings,
    ScannedEntry, SourceKind, StartupEntry, UiSnapshot, UiStats,
};
use crate::scanner;
use crate::storage::StoragePaths;
use crate::win_utils;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

#[derive(Clone)]
pub struct GuardEngine {
    pub state: Arc<Mutex<AppStateData>>,
    pub paths: StoragePaths,
}

impl GuardEngine {
    pub fn new() -> Self {
        let paths = StoragePaths::resolve();
        let loaded = paths.load();
        Self {
            state: Arc::new(Mutex::new(loaded)),
            paths,
        }
    }

    pub fn snapshot(&self) -> UiSnapshot {
        let state = self.state.lock().unwrap();
        let mut allowed = 0;
        let mut disabled = 0;
        let mut blocked = 0;
        let mut pending = 0;
        let mut tampered = 0;

        for e in &state.entries {
            match e.status {
                EntryStatus::Allowed => allowed += 1,
                EntryStatus::Disabled => disabled += 1,
                EntryStatus::Blocked => blocked += 1,
                EntryStatus::Pending => pending += 1,
                EntryStatus::Tampered => tampered += 1,
            }
        }

        UiSnapshot {
            is_admin: win_utils::is_elevated(),
            self_autostart: enforcer::is_self_autostart_enabled(),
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
            },
        }
    }

    /// Runs a scan and reconciles the live Windows startup state against the whitelist.
    pub fn scan_and_enforce(&self, include_tasks: bool, app_handle: Option<&AppHandle>) {
        let scan_tasks = {
            let s = self.state.lock().unwrap();
            include_tasks && s.settings.scan_scheduled_tasks
        };

        let scanned = scanner::scan_all(scan_tasks);
        let now = Utc::now().to_rfc3339();
        let mut alerts: Vec<GuardAlertPayload> = Vec::new();
        let mut changed = false;

        {
            let mut state = self.state.lock().unwrap();

            if !state.initialized {
                // First run: populate baseline whitelist with everything currently in the system
                // so nothing breaks out of the box.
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

                // Mark entries that were scanned this cycle as absent first;
                // they will be flipped back to true if found in scanned_map.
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
                        // Known entry
                        if !item.enabled_in_system {
                            continue;
                        }
                        let status = state.entries[idx].status.clone();
                        let old_command = state.entries[idx].command.clone();
                        state.entries[idx].last_seen = now.clone();

                        match status {
                            EntryStatus::Allowed => {
                                if old_command != item.command {
                                    // Whitelisted entry command was modified externally!
                                    state.entries[idx].original_command = Some(old_command.clone());
                                    state.entries[idx].command = item.command.clone();
                                    state.entries[idx].status = EntryStatus::Tampered;
                                    state.entries[idx].present_in_system = true;
                                    changed = true;

                                    if guard_enabled && auto_block {
                                        let entry_clone = state.entries[idx].clone();
                                        match enforcer::disable_or_quarantine(
                                            &entry_clone,
                                            &self.paths.quarantine_dir,
                                        ) {
                                            Ok(qpath) => {
                                                state.entries[idx].present_in_system = false;
                                                if qpath.is_some() {
                                                    state.entries[idx].quarantine_path = qpath;
                                                }
                                                state.push_event(GuardEvent::new(
                                                    "block",
                                                    "Подмена команды заблокирована",
                                                    &item.name,
                                                    format!(
                                                        "Было: {} -> Стало: {}",
                                                        old_command, item.command
                                                    ),
                                                ));
                                            }
                                            Err(err) => {
                                                state.push_event(GuardEvent::new(
                                                    "error",
                                                    "Подмена команды (ошибка блокировки)",
                                                    &item.name,
                                                    err,
                                                ));
                                            }
                                        }
                                    } else {
                                        state.push_event(GuardEvent::new(
                                            "warn",
                                            "Изменена команда записи",
                                            &item.name,
                                            format!(
                                                "Было: {} -> Стало: {}",
                                                old_command, item.command
                                            ),
                                        ));
                                    }

                                    alerts.push(GuardAlertPayload {
                                        title: format!("Изменена запись: {}", item.name),
                                        message: "Команда запуска в Whitelist была изменена извне."
                                            .to_string(),
                                        level: "block".to_string(),
                                        entry_id: id,
                                    });
                                } else if !state.entries[idx].present_in_system {
                                    state.entries[idx].present_in_system = true;
                                    changed = true;
                                }
                            }
                            EntryStatus::Disabled | EntryStatus::Blocked => {
                                // Previously disabled or blocked entry tried to sneak back in!
                                state.entries[idx].command = item.command.clone();
                                changed = true;

                                if guard_enabled && auto_block {
                                    let entry_clone = state.entries[idx].clone();
                                    match enforcer::disable_or_quarantine(
                                        &entry_clone,
                                        &self.paths.quarantine_dir,
                                    ) {
                                        Ok(qpath) => {
                                            state.entries[idx].status = EntryStatus::Blocked;
                                            state.entries[idx].present_in_system = false;
                                            if qpath.is_some() {
                                                state.entries[idx].quarantine_path = qpath;
                                            }
                                            state.push_event(GuardEvent::new(
                                                "block",
                                                "Повторная попытка заблокирована",
                                                &item.name,
                                                format!("Источник: {}", item.location),
                                            ));
                                            alerts.push(GuardAlertPayload {
                                                title: format!("Заблокирован повтор: {}", item.name),
                                                message: format!(
                                                    "Отключённая программа снова прописалась в {}",
                                                    item.source.label()
                                                ),
                                                level: "block".to_string(),
                                                entry_id: id,
                                            });
                                        }
                                        Err(err) => {
                                            state.entries[idx].status = EntryStatus::Pending;
                                            state.entries[idx].present_in_system = true;
                                            state.push_event(GuardEvent::new(
                                                "error",
                                                "Не удалось заблокировать повтор",
                                                &item.name,
                                                err,
                                            ));
                                        }
                                    }
                                } else {
                                    state.entries[idx].present_in_system = true;
                                }
                            }
                            EntryStatus::Pending | EntryStatus::Tampered => {
                                if !state.entries[idx].present_in_system {
                                    state.entries[idx].present_in_system = true;
                                    changed = true;
                                }
                            }
                        }
                    } else {
                        // Brand-new unknown entry!
                        if !item.enabled_in_system {
                            // Ignore newly spotted scheduled tasks that are already disabled.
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

                        if guard_enabled && auto_block {
                            match enforcer::disable_or_quarantine(
                                &candidate,
                                &self.paths.quarantine_dir,
                            ) {
                                Ok(qpath) => {
                                    let mut blocked_entry = candidate;
                                    blocked_entry.status = EntryStatus::Blocked;
                                    blocked_entry.present_in_system = false;
                                    blocked_entry.quarantine_path = qpath;
                                    state.entries.insert(0, blocked_entry);
                                    state.push_event(GuardEvent::new(
                                        "block",
                                        "Заблокирован новый автозапуск",
                                        &item.name,
                                        format!("{} | {}", item.source.label(), item.command),
                                    ));
                                    alerts.push(GuardAlertPayload {
                                        title: format!("Заблокирован: {}", item.name),
                                        message: format!(
                                            "Попытка прописаться в {} остановлена.",
                                            item.source.label()
                                        ),
                                        level: "block".to_string(),
                                        entry_id: id,
                                    });
                                }
                                Err(err) => {
                                    state.entries.insert(0, candidate);
                                    state.push_event(GuardEvent::new(
                                        "error",
                                        "Новый автозапуск (ошибка блокировки)",
                                        &item.name,
                                        err,
                                    ));
                                    alerts.push(GuardAlertPayload {
                                        title: format!("Требуется действие: {}", item.name),
                                        message: "Обнаружен новый автозапуск, но не хватило прав для автоблокировки.".to_string(),
                                        level: "warn".to_string(),
                                        entry_id: id,
                                    });
                                }
                            }
                        } else {
                            state.entries.insert(0, candidate);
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

                if changed {
                    let _ = self.paths.save(&state);
                }
            }
        }

        if let Some(app) = app_handle {
            if changed {
                let _ = app.emit("state-updated", ());
            }
            for alert in alerts {
                let _ = app.emit("guard-alert", alert);
            }
        }
    }

    pub fn allow_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let entry_clone = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.state.lock().unwrap();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.status = EntryStatus::Allowed;
                entry.present_in_system = true;
                entry.original_command = None;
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
        let entry_clone = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        let qpath = enforcer::disable_or_quarantine(&entry_clone, &self.paths.quarantine_dir)?;

        {
            let mut state = self.state.lock().unwrap();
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

    pub fn delete_entry(&self, id: &str) -> Result<UiSnapshot, String> {
        let entry_clone = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        if entry_clone.present_in_system {
            let _ = enforcer::disable_or_quarantine(&entry_clone, &self.paths.quarantine_dir);
        }
        enforcer::delete_quarantined_artifact(&entry_clone)?;

        {
            let mut state = self.state.lock().unwrap();
            state.entries.retain(|e| e.id != id);
            state.push_event(GuardEvent::new(
                "warn",
                "Удалено навсегда",
                &entry_clone.name,
                format!("Запись удалена из списка и карантина ({})", entry_clone.location),
            ));
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn accept_tampered(&self, id: &str) -> Result<UiSnapshot, String> {
        let entry_clone = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.state.lock().unwrap();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.original_command = None;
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
        let mut entry_clone = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| "Запись не найдена".to_string())?
        };

        let original = entry_clone
            .original_command
            .clone()
            .ok_or_else(|| "Оригинальная команда не сохранена".to_string())?;
        entry_clone.command = original.clone();

        enforcer::enable_or_restore(&entry_clone)?;

        {
            let mut state = self.state.lock().unwrap();
            if let Some(entry) = state.entries.iter_mut().find(|e| e.id == id) {
                entry.command = original.clone();
                entry.original_command = None;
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

    pub fn update_settings(&self, mut settings: GuardSettings) -> Result<UiSnapshot, String> {
        settings.poll_interval_secs = settings.poll_interval_secs.clamp(1, 60);
        {
            let mut state = self.state.lock().unwrap();
            state.settings = settings;
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn toggle_self_autostart(&self, enable: bool) -> Result<UiSnapshot, String> {
        let maybe_scanned = enforcer::set_self_autostart(enable)?;
        let now = Utc::now().to_rfc3339();

        {
            let mut state = self.state.lock().unwrap();
            if let Some(item) = maybe_scanned {
                let id = item.compute_id();
                if let Some(existing) = state.entries.iter_mut().find(|e| e.id == id) {
                    existing.status = EntryStatus::Allowed;
                    existing.command = item.command;
                    existing.present_in_system = true;
                    existing.last_seen = now;
                } else {
                    state.entries.insert(
                        0,
                        build_entry(id, &item, EntryStatus::Allowed, true, None, &now),
                    );
                }
                state.push_event(GuardEvent::new(
                    "info",
                    "Автозапуск AutorunGuard включён",
                    enforcer::SELF_AUTORUN_NAME,
                    "Добавлен в HKCU\\Run и автоматически внесён в Whitelist",
                ));
            } else {
                state
                    .entries
                    .retain(|e| e.name != enforcer::SELF_AUTORUN_NAME);
                state.push_event(GuardEvent::new(
                    "info",
                    "Автозапуск AutorunGuard отключён",
                    enforcer::SELF_AUTORUN_NAME,
                    "Удалён из HKCU\\Run",
                ));
            }
            self.paths.save(&state)?;
        }

        Ok(self.snapshot())
    }

    pub fn clear_events(&self) -> Result<UiSnapshot, String> {
        {
            let mut state = self.state.lock().unwrap();
            state.events.clear();
            self.paths.save(&state)?;
        }
        Ok(self.snapshot())
    }

    pub fn export_json(&self) -> Result<String, String> {
        let state = self.state.lock().unwrap();
        serde_json::to_string_pretty(&*state)
            .map_err(|e| format!("Ошибка экспорта JSON: {e}"))
    }

    pub fn start_background_watcher(&self, app_handle: AppHandle) {
        let engine = self.clone();
        tauri::async_runtime::spawn(async move {
            // Immediate full scan on startup (initializes baseline whitelist if first run).
            engine.scan_and_enforce(true, Some(&app_handle));

            let mut tick: u64 = 0;
            loop {
                let interval = {
                    let s = engine.state.lock().unwrap();
                    s.settings.poll_interval_secs.clamp(1, 60)
                };
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                tick = tick.wrapping_add(1);

                let should_scan = {
                    let s = engine.state.lock().unwrap();
                    s.settings.guard_enabled
                };
                if !should_scan {
                    continue;
                }

                // Scan Registry + Startup folders every tick; Scheduled Tasks every 6 ticks.
                let include_tasks = tick % 6 == 0;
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
        source: item.source.clone(),
        status,
        present_in_system,
        quarantine_path,
        critical_hint: detect_critical_hint(&item.name, &item.command),
        first_seen: now.to_string(),
        last_seen: now.to_string(),
    }
}
