//! The AegisNet desktop app: wires the engines to the dashboard and the system tray.

pub mod commands;
pub mod state;
mod tray;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use aegis_types::{events, AegisSettings};
use anyhow::{Context, Result};
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Emitter, Manager, RunEvent, Runtime, WindowEvent};

use state::{AppState, Tick};

const MAIN_WINDOW: &str = "main";
const TICK: Duration = Duration::from_secs(1);

pub fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("aegis=debug,aegisnet=debug")
        .init();

    let app = commands::register(tauri::Builder::default())
        // A second launch ends inside `build`, before it could take over the database, the ETW
        // session or the firewall of the first one.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show_window(app);
        }))
        .setup(|app| Ok(tray::create(app)?))
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .on_page_load(|webview, page| {
            if page.event() == PageLoadEvent::Finished {
                webview.state::<Arc<AppState>>().replay_prompts();
            }
        })
        .build(tauri::generate_context!())?;

    let enforce = aegis_core::is_process_elevated();
    let state = Arc::new(AppState::open(&database_path()?, enforce)?);
    app.manage(Arc::clone(&state));
    state.start()?;

    let (stop, stopped) = mpsc::channel();
    let ticker = std::thread::Builder::new().name("aegis-ticker".to_owned());
    let (handle, ticking) = (app.handle().clone(), Arc::clone(&state));
    let ticker = ticker.spawn(move || run_ticker(&handle, &ticking, &stopped))?;

    let mut running = Some((stop, ticker));
    app.run(move |_, event| {
        if let RunEvent::Exit = event {
            if let Some((stop, ticker)) = running.take() {
                drop(stop);
                if ticker.join().is_err() {
                    tracing::error!("the ticker thread panicked");
                }
                state.shutdown();
            }
        }
    });
    Ok(())
}

/// `%APPDATA%\AegisNet\aegisnet.db`, where `aegis-mcp` looks for it too.
fn database_path() -> Result<PathBuf> {
    let app_data = std::env::var_os("APPDATA").context("APPDATA is not set")?;
    Ok(Path::new(&app_data).join("AegisNet").join("aegisnet.db"))
}

/// Ticks once per second until the sender is dropped.
///
/// It must never wait for the main thread, which joins this one on exit.
fn run_ticker(app: &AppHandle, state: &AppState, stopped: &Receiver<()>) {
    let mut next = Instant::now();
    loop {
        // Counted from the previous deadline, so that ticks keep pace with the sampler.
        next = (next + TICK).max(Instant::now());
        let wait = next.saturating_duration_since(Instant::now());
        if stopped.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
            return;
        }
        publish(app, &state.tick());
    }
}

/// Shows new settings in the tray menu and tells the dashboard, whichever of them made the change.
fn announce_settings<R: Runtime>(app: &AppHandle<R>, settings: &AegisSettings) {
    tray::sync(app, settings);
    if let Err(error) = app.emit(events::SETTINGS_CHANGED, settings) {
        tracing::warn!(%error, "announcing the new settings failed");
    }
}

fn publish(app: &AppHandle, tick: &Tick) {
    let mut result = Ok(());
    for sample in &tick.samples {
        result = result.and(app.emit(events::THROUGHPUT_TICK, sample));
    }
    for connection in &tick.connections {
        result = result.and(app.emit(events::CONNECTION_UPSERT, connection));
    }
    for alert in &tick.alerts {
        result = result.and(app.emit(events::ANOMALY_ALERT, alert));
    }
    for prompt in &tick.prompts {
        result = result.and(app.emit(events::ASK_TO_CONNECT, prompt));
    }
    if let Err(error) = result {
        tracing::warn!(%error, "sending events to the dashboard failed");
    }
    // Nobody can answer a prompt in a window that is hidden in the tray.
    if !tick.prompts.is_empty() {
        if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
            let _ = window.show();
        }
    }
}
