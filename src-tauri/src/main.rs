#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod enforcer;
mod guard;
mod i18n;
mod models;
mod scanner;
mod storage;
mod tasks_com;
mod watcher;
mod win_utils;

use guard::GuardEngine;
use models::{params_map, AppError, GuardSettings, UiSnapshot};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent, Wry};
use win_utils::SingleInstanceGuard;

struct UiChromeState {
    open_item: MenuItem<Wry>,
    scan_item: MenuItem<Wry>,
    quit_item: MenuItem<Wry>,
    tray_icon: TrayIcon<Wry>,
}

fn apply_locale_to_chrome(app: &AppHandle, locale: &str) {
    if let Some(chrome) = app.try_state::<UiChromeState>() {
        let _ = chrome.open_item.set_text(i18n::t(locale, "tray.open"));
        let _ = chrome.scan_item.set_text(i18n::t(locale, "tray.scan"));
        let _ = chrome.quit_item.set_text(i18n::t(locale, "tray.quit"));
        let _ = chrome
            .tray_icon
            .set_tooltip(Some(i18n::t(locale, "tray.tooltip")));
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_title(&i18n::t(locale, "app.title"));
    }
}

fn internal_join_err(context: &str, err: impl std::fmt::Display) -> AppError {
    let detail = err.to_string();
    AppError::with_params(
        "internal_error",
        format!("{context}: {detail}"),
        params_map([("detail", detail)]),
    )
}

#[tauri::command]
fn get_locales() -> Vec<i18n::LocaleInfo> {
    i18n::list_locales()
}

#[tauri::command]
fn get_locale_bundle(code: String) -> i18n::LocaleBundle {
    i18n::get_bundle(&code)
}

#[tauri::command]
fn get_snapshot(engine: State<'_, GuardEngine>) -> UiSnapshot {
    engine.snapshot()
}

#[tauri::command]
async fn rescan_now(
    engine: State<'_, GuardEngine>,
    app: AppHandle,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || {
        eng.scan_and_enforce(true, Some(&app));
        eng.snapshot()
    })
    .await
    .map_err(|e| internal_join_err("Background scan failed", e))
}

#[tauri::command]
async fn allow_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.allow_entry(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn disable_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.disable_entry(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn block_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.block_entry(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn delete_entry(engine: State<'_, GuardEngine>, id: String) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.delete_entry(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn bulk_action(
    engine: State<'_, GuardEngine>,
    ids: Vec<String>,
    action: String,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.bulk_action(ids, &action))
        .await
        .map_err(|e| internal_join_err("Bulk action failed", e))?
}

#[tauri::command]
async fn accept_tampered(
    engine: State<'_, GuardEngine>,
    id: String,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.accept_tampered(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn restore_tampered(
    engine: State<'_, GuardEngine>,
    id: String,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.restore_tampered(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn cleanup_missing_entries(engine: State<'_, GuardEngine>) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.cleanup_missing_entries())
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn open_entry_location(engine: State<'_, GuardEngine>, id: String) -> Result<(), AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.open_entry_location(&id))
        .await
        .map_err(|e| internal_join_err("Command execution failed", e))?
}

#[tauri::command]
async fn update_settings(
    app: AppHandle,
    engine: State<'_, GuardEngine>,
    settings: GuardSettings,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    let snapshot = tokio::task::spawn_blocking(move || eng.update_settings(settings))
        .await
        .map_err(|e| internal_join_err("Failed to save settings", e))??;

    apply_locale_to_chrome(&app, &snapshot.active_locale);
    Ok(snapshot)
}

#[tauri::command]
async fn toggle_self_autostart(
    engine: State<'_, GuardEngine>,
    enable: bool,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.toggle_self_autostart(enable))
        .await
        .map_err(|e| internal_join_err("Failed to update autostart", e))?
}

#[tauri::command]
async fn clear_events(engine: State<'_, GuardEngine>) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || eng.clear_events())
        .await
        .map_err(|e| internal_join_err("Failed to clear event log", e))?
}

#[tauri::command]
fn export_whitelist(engine: State<'_, GuardEngine>) -> Result<String, AppError> {
    engine.export_json()
}

#[tauri::command]
async fn import_whitelist(
    app: AppHandle,
    engine: State<'_, GuardEngine>,
    json: String,
) -> Result<UiSnapshot, AppError> {
    let eng = engine.inner().clone();
    let snapshot = tokio::task::spawn_blocking(move || eng.import_json(&json))
        .await
        .map_err(|e| internal_join_err("Failed to import whitelist", e))??;

    apply_locale_to_chrome(&app, &snapshot.active_locale);
    Ok(snapshot)
}

#[tauri::command]
fn open_data_folder(engine: State<'_, GuardEngine>) -> Result<(), AppError> {
    win_utils::open_folder_in_explorer(&engine.paths.data_dir)
}

#[tauri::command]
fn relaunch_as_admin(
    app: AppHandle,
    instance_guard: State<'_, SingleInstanceGuard>,
) -> Result<(), AppError> {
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
            let initial_locale = engine.active_locale();

            // Tag the main window with a locale-independent property for single-instance focus,
            // and hide it immediately if launched with --minimized (from Windows autostart).
            if let Some(window) = app.get_webview_window("main") {
                #[cfg(windows)]
                if let Ok(hwnd) = window.hwnd() {
                    win_utils::tag_main_window(hwnd.0 as isize);
                }
                if start_minimized {
                    let _ = window.hide();
                }
            }

            // Build system tray menu so AutorunGuard can quietly protect startup in background.
            let open_item = MenuItem::with_id(
                app,
                "open",
                i18n::t(&initial_locale, "tray.open"),
                true,
                None::<&str>,
            )?;
            let scan_item = MenuItem::with_id(
                app,
                "scan",
                i18n::t(&initial_locale, "tray.scan"),
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(
                app,
                "quit",
                i18n::t(&initial_locale, "tray.quit"),
                true,
                None::<&str>,
            )?;
            let menu = Menu::with_items(app, &[&open_item, &scan_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip(i18n::t(&initial_locale, "tray.tooltip"))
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
            let tray_icon = tray_builder.build(app)?;

            app.manage(UiChromeState {
                open_item,
                scan_item,
                quit_item,
                tray_icon,
            });
            apply_locale_to_chrome(app.handle(), &initial_locale);

            // Allow a second (even non-elevated) instance to focus this window across UIPI.
            let focus_app = app.handle().clone();
            app.state::<SingleInstanceGuard>()
                .spawn_focus_listener(move || show_main_window(&focus_app));

            // Start real-time event-driven + fallback autorun monitoring loop.
            engine.start_background_watcher(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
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
            WindowEvent::Destroyed => {
                #[cfg(windows)]
                if window.label() == "main" {
                    if let Ok(hwnd) = window.hwnd() {
                        win_utils::untag_main_window(hwnd.0 as isize);
                    }
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_locales,
            get_locale_bundle,
            get_snapshot,
            rescan_now,
            allow_entry,
            disable_entry,
            block_entry,
            delete_entry,
            bulk_action,
            accept_tampered,
            restore_tampered,
            cleanup_missing_entries,
            open_entry_location,
            update_settings,
            toggle_self_autostart,
            clear_events,
            export_whitelist,
            import_whitelist,
            open_data_folder,
            relaunch_as_admin,
        ])
        .run(tauri::generate_context!())
        .expect("Failed to start AutorunGuard");
}
