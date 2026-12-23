//! System tray icon with the quick actions.

use std::sync::Arc;

use aegis_types::AegisSettings;
use tauri::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, Runtime};

use crate::state::AppState;
use crate::MAIN_WINDOW;

struct Toggles<R: Runtime> {
    firewall: CheckMenuItem<R>,
    ask: CheckMenuItem<R>,
}

pub(crate) fn create<R: Runtime>(app: &App<R>) -> tauri::Result<()> {
    let settings = app.state::<Arc<AppState>>().settings();
    let item = |id, text| MenuItem::with_id(app, id, text, true, None::<&str>);
    let check = |id, text, on| CheckMenuItem::with_id(app, id, text, true, on, None::<&str>);

    let window = item("window", "Show / Hide AegisNet")?;
    let firewall = check("firewall", "Firewall", settings.firewall_enabled)?;
    let ask = check("ask", "Ask-to-Connect", settings.ask_to_connect_enabled)?;
    let quit = item("quit", "Quit")?;
    let line = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&window, &line, &firewall, &ask, &line, &quit])?;

    let mut tray = TrayIconBuilder::new()
        .tooltip("AegisNet")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(on_menu_event)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    app.manage(Toggles { firewall, ask });
    Ok(())
}

/// Shows the current settings in the tray menu.
pub(crate) fn sync<R: Runtime>(app: &AppHandle<R>, settings: &AegisSettings) {
    if let Some(toggles) = app.try_state::<Toggles<R>>() {
        let _ = toggles.firewall.set_checked(settings.firewall_enabled);
        let _ = toggles.ask.set_checked(settings.ask_to_connect_enabled);
    }
}

pub(crate) fn show_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn toggle_window<R: Runtime>(app: &AppHandle<R>) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    if window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false) {
        let _ = window.hide();
    } else {
        show_window(app);
    }
}

fn on_menu_event<R: Runtime>(app: &AppHandle<R>, event: MenuEvent) {
    match event.id().as_ref() {
        "window" => toggle_window(app),
        "firewall" => change(app, |s| s.firewall_enabled = !s.firewall_enabled),
        "ask" => change(app, |s| {
            s.ask_to_connect_enabled = !s.ask_to_connect_enabled
        }),
        "quit" => app.exit(0),
        _ => {}
    }
}

fn change<R: Runtime>(app: &AppHandle<R>, change: impl FnOnce(&mut AegisSettings)) {
    let state = app.state::<Arc<AppState>>();
    if let Err(error) = state.change_settings(change) {
        tracing::error!("changing settings from the tray failed: {error:#}");
    }
    // Windows has already flipped the check mark, so correct it after a failure too.
    sync(app, &state.settings());
}
