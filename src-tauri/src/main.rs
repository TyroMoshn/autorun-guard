#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod enforcer;
mod guard;
mod models;
mod scanner;
mod storage;
mod win_utils;

use guard::GuardEngine;
use models::{GuardSettings, UiSnapshot};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use win_utils::SingleInstanceGuard;

#[tauri::command]
fn get_snapshot(engine: State<'_, GuardEngine>) -> UiSnapshot {
    engine.snapshot()
}

#[tauri::command]
async fn rescan_now(engine: State<'_, GuardEngine>, app: AppHandle) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || {
        eng.scan_and_enforce(true, Some(&app));
        eng.snapshot()
    })
    .await
    .map_err(|e| format!("Ошибка фонового сканирования: {e}"))
}

#[tauri::command]
async fn allow_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.allow_entry(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn disable_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.disable_entry(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn block_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.block_entry(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn delete_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.delete_entry(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn accept_tampered(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.accept_tampered(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn restore_tampered(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.restore_tampered(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn cleanup_missing_entries(engine: State<'_, GuardEngine>) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.cleanup_missing_entries())
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn open_entry_location(engine: State<'_, GuardEngine>, id: String) -> Result<(), String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.open_entry_location(&id))
        .await
        .map_err(|e| format!("Ошибка выполнения команды: {e}"))?
}

#[tauri::command]
async fn update_settings(
    engine: State<'_, GuardEngine>,
    settings: GuardSettings,
) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.update_settings(settings))
        .await
        .map_err(|e| format!("Ошибка сохранения настроек: {e}"))?
}

#[tauri::command]
async fn toggle_self_autostart(
    engine: State<'_, GuardEngine>,
    enable: bool,
) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.toggle_self_autostart(enable))
        .await
        .map_err(|e| format!("Ошибка настройки автозапуска: {e}"))?
}

#[tauri::command]
async fn clear_events(engine: State<'_, GuardEngine>) -> Result<UiSnapshot, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.clear_events())
        .await
        .map_err(|e| format!("Ошибка очистки журнала: {e}"))?
}

#[tauri::command]
fn export_whitelist(engine: State<'_, GuardEngine>) -> Result<String, String> {
    engine.export_json()
}

#[tauri::command]
fn open_data_folder(engine: State<'_, GuardEngine>) -> Result<(), String> {
    win_utils::open_folder_in_explorer(&engine.paths.data_dir)
}

#[tauri::command]
fn relaunch_as_admin(
    app: AppHandle,
    instance_guard: State<'_, SingleInstanceGuard>,
) -> Result<(), String> {
    // Release the single-instance mutex BEFORE launching the elevated process
    // so the new elevated instance never exits thinking we are still running.
    instance_guard.release();
    if let Err(err) = win_utils::relaunch_as_admin() {
        instance_guard.reacquire();
        return Err(err);
    }
    app.exit(0);
    Ok(())
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    let Some(instance_guard) = SingleInstanceGuard::acquire() else {
        // Another instance is already running and has been brought to focus.
        return;
    };

    let engine = GuardEngine::new();
    let start_minimized = std::env::args().any(|arg| arg == "--minimized");

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(instance_guard)
        .manage(engine.clone())
        .setup(move |app| {
            // Hide window immediately if launched with --minimized (from Windows autostart).
            if start_minimized {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }

            // Build system tray menu so AutorunGuard can quietly protect startup in background.
            let open_item =
                MenuItem::with_id(app, "open", "Открыть AutorunGuard", true, None::<&str>)?;
            let scan_item =
                MenuItem::with_id(app, "scan", "Сканировать сейчас", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(
                app,
                "quit",
                "Выход (остановить защиту)",
                true,
                None::<&str>,
            )?;
            let menu = Menu::with_items(app, &[&open_item, &scan_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("AutorunGuard — Whitelist автозапуска")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "scan" => {
                        let eng = app.state::<GuardEngine>().inner().clone();
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            eng.scan_and_enforce(true, Some(&app_handle));
                        });
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder.build(app)?;

            // Start real-time autorun monitoring loop.
            engine.start_background_watcher(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let minimize_to_tray = {
                    let eng = window.app_handle().state::<GuardEngine>();
                    let s = eng.lock_state();
                    s.settings.minimize_to_tray
                };
                if minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            rescan_now,
            allow_entry,
            disable_entry,
            block_entry,
            delete_entry,
            accept_tampered,
            restore_tampered,
            cleanup_missing_entries,
            open_entry_location,
            update_settings,
            toggle_self_autostart,
            clear_events,
            export_whitelist,
            open_data_folder,
            relaunch_as_admin,
        ])
        .run(tauri::generate_context!())
        .expect("Ошибка запуска AutorunGuard");
}
