mod alerts;
mod bounty;
mod lab;
mod term;
mod tools;

use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};

/// Current lab status for the UI. Never fails: problems come back as a plain-language status.
#[tauri::command]
async fn lab_status() -> lab::LabStatus {
    lab::status().await
}

#[tauri::command]
async fn vpn_files() -> Result<Vec<lab::VpnFile>, String> {
    lab::vpn_files().await
}

#[tauri::command]
async fn connect(file: String) -> Result<(), String> {
    lab::connect(&file).await
}

#[tauri::command]
async fn add_vpn_file(name: String, content: String) -> Result<lab::VpnFile, String> {
    lab::add_vpn_file(&name, &content).await
}

#[tauri::command]
async fn start_lab() -> Result<(), String> {
    // One mode at a time: the bounty guard goes before the lab starts (CONTRACTS §9.1).
    tauri::async_runtime::spawn_blocking(bounty::guard_stop_if_running).await.map_err(|e| e.to_string())??;
    lab::start_lab().await
}

#[tauri::command]
async fn stop_lab() -> Result<(), String> {
    lab::stop_lab().await
}

#[tauri::command]
async fn disconnect() -> Result<(), String> {
    lab::disconnect().await
}

#[tauri::command]
async fn set_target(ip: String) -> Result<(), String> {
    lab::set_target(&ip).await
}

#[tauri::command]
async fn term_open(
    cols: u16,
    rows: u16,
    on_event: Channel<term::TermEvent>,
    terms: State<'_, term::Terminals>,
) -> Result<u32, String> {
    terms.open(cols, rows, on_event).await
}

/// Show an existing shell in the calling window (used by a popped-out terminal and when one moves back in).
#[tauri::command]
async fn term_attach(id: u32, on_event: Channel<term::TermEvent>, terms: State<'_, term::Terminals>) -> Result<(), String> {
    terms.attach(id, on_event).await
}

/// Move a shell into its own window. Closing that window (or `term_dock`) tells the main window to take it back.
#[tauri::command]
async fn term_popout(app: AppHandle, id: u32, title: String) -> Result<(), String> {
    let label = format!("term-{id}");
    if let Some(w) = app.get_webview_window(&label) {
        return w.set_focus().map_err(|e| e.to_string());
    }
    let window = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(format!("index.html?popout={id}").into()))
        .title(format!("Lab Tool: {title}"))
        .inner_size(900.0, 560.0)
        .min_inner_size(360.0, 200.0)
        .build()
        .map_err(|e| format!("Couldn't open the terminal in its own window: {e}"))?;
    let handle = app.clone();
    window.on_window_event(move |event| {
        if matches!(event, WindowEvent::Destroyed) {
            let _ = handle.emit_to("main", "term-docked", id);
            if let Some(main) = handle.get_webview_window("main") {
                let _ = main.set_focus();
            }
        }
    });
    Ok(())
}

/// Close the calling pop-out window; the main window takes the terminal back.
#[tauri::command]
async fn term_dock(window: tauri::WebviewWindow) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
async fn term_write(id: u32, data: String, terms: State<'_, term::Terminals>) -> Result<(), String> {
    terms.write(id, &data).await
}

#[tauri::command]
async fn term_resize(id: u32, cols: u16, rows: u16, terms: State<'_, term::Terminals>) -> Result<(), String> {
    terms.resize(id, cols, rows).await
}

#[tauri::command]
async fn term_close(id: u32, terms: State<'_, term::Terminals>) -> Result<(), String> {
    terms.close(id).await;
    Ok(())
}

#[tauri::command]
fn burp_status(tools: State<'_, tools::Tools>) -> tools::ToolStatus {
    tools.burp_status()
}

#[tauri::command]
fn open_burp(app: AppHandle, tools: State<'_, tools::Tools>) -> Result<(), String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    tools.open_burp(dir)
}

#[tauri::command]
fn wireshark_status(tools: State<'_, tools::Tools>) -> tools::ToolStatus {
    tools.wireshark_status()
}

#[tauri::command]
async fn watch_traffic(tools: State<'_, tools::Tools>) -> Result<(), String> {
    tools.watch_traffic().await
}

#[tauri::command]
fn claude_status() -> tools::ToolStatus {
    tools::claude_status()
}

#[tauri::command]
fn open_tutor() -> Result<(), String> {
    tools::open_tutor()
}

#[tauri::command]
fn get_tool(tool: String) -> Result<(), String> {
    tools::open_download(&tool)
}

/// Programs screen (CONTRACTS §9): cached ranking from the workspace, no network.
#[tauri::command]
async fn bounty_ranking() -> Result<bounty::Ranking, String> {
    tauri::async_runtime::spawn_blocking(bounty::ranking).await.map_err(|e| e.to_string())?
}

/// Incremental Intigriti sync with progress, then the changes it found. One at a time.
#[tauri::command]
async fn bounty_refresh(app: AppHandle, on_event: Channel<bounty::SyncEvent>, state: State<'_, bounty::Bounty>) -> Result<(), String> {
    state.refresh(Some(app), Some(on_event)).await
}

/// Next/last background sync and the recent notifications (CONTRACTS §9.2).
#[tauri::command]
async fn bounty_alert_state(app: AppHandle) -> Result<alerts::AlertState, String> {
    tauri::async_runtime::spawn_blocking(move || app.state::<bounty::Bounty>().alert_state()).await.map_err(|e| e.to_string())
}

/// Open a program page (Intigriti, Bugcrowd, HackerOne) in the default browser (nothing else).
#[tauri::command]
fn open_program(url: String) -> Result<(), String> {
    bounty::open_program(&url)
}

/// The scope guard's state (CONTRACTS §9.1).
#[tauri::command]
async fn bounty_guard_status() -> Result<bounty::GuardStatus, String> {
    tauri::async_runtime::spawn_blocking(bounty::guard_status).await.map_err(|e| e.to_string())?
}

/// Start the guard if needed, then switch it to `handle`.
#[tauri::command]
async fn bounty_use(app: AppHandle, handle: String) -> Result<bounty::GuardStatus, String> {
    let h = handle.clone();
    let st = tauri::async_runtime::spawn_blocking(move || bounty::use_program(&h)).await.map_err(|e| e.to_string())??;
    // First use of a program: build its host list in the background (passive, CONTRACTS §10.1).
    if bounty::needs_passive(&handle) {
        bounty::spawn_passive(app, vec![handle]);
    }
    Ok(st)
}

/// The look-here rows for a program (CONTRACTS §10.4).
#[tauri::command]
async fn bounty_recon_list(handle: String) -> Result<Vec<bounty::ReconRow>, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::recon_list(&handle)).await.map_err(|e| e.to_string())?
}

/// Scope suggestions for a program (BE-39, CONTRACTS §2.2).
#[tauri::command]
async fn bounty_scope_suggestions(handle: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::scope_suggestions(&handle)).await.map_err(|e| e.to_string())?
}

/// Approve or reject one suggested scope addition: only from a key press in the app.
#[tauri::command]
async fn bounty_scope_decide(handle: String, host: String, approve: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::scope_decide(&handle, &host, approve)).await.map_err(|e| e.to_string())?
}

/// Map the guard's active program through the guard, progress on the channel. One at a time.
#[tauri::command]
async fn bounty_recon_map(app: AppHandle, on_event: Channel<bounty::SyncEvent>, state: State<'_, bounty::Bounty>) -> Result<(), String> {
    state.recon_map(app, on_event).await
}

/// Stop a running map or exposure check (CONTRACTS §10.2); results so far are kept.
#[tauri::command]
async fn bounty_recon_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(bounty::recon_stop).await.map_err(|e| e.to_string())?
}

/// Curated exposure checks on the active program's live hosts, through the guard (CONTRACTS §10.6).
#[tauri::command]
async fn bounty_recon_exposures(app: AppHandle, on_event: Channel<bounty::SyncEvent>, state: State<'_, bounty::Bounty>) -> Result<(), String> {
    state.recon_exposures(app, on_event).await
}

/// Stop the guard (never purges).
#[tauri::command]
async fn bounty_guard_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(bounty::guard_stop).await.map_err(|e| e.to_string())?
}

/// Burp through the guard; `Some(note)` when Burp was already open.
#[tauri::command]
async fn bounty_open_burp() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(bounty::open_burp).await.map_err(|e| e.to_string())?
}

/// Record the application state of a private program (CONTRACTS §11.1).
#[tauri::command]
async fn bounty_set_application(handle: String, state: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::set_application(&handle, &state)).await.map_err(|e| e.to_string())?
}

/// Load one Bugcrowd or HackerOne program by its link, or load it again (CONTRACTS §2.5).
#[tauri::command]
async fn bounty_program_load(link: String, no_scanners: bool) -> Result<bounty::LoadedProgram, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::load_program(&link, no_scanners)).await.map_err(|e| e.to_string())?
}

/// Add a target you may test outside a platform, or replace one (CONTRACTS §2.1).
#[tauri::command]
async fn bounty_manual_add(target: bounty::NewTarget) -> Result<bounty::AddedTarget, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::manual_add(&target)).await.map_err(|e| e.to_string())?
}

/// Manual targets and loaded programs from the workspace (CONTRACTS §11.3), no network.
#[tauri::command]
async fn bounty_manual_list() -> Result<Vec<bounty::ManualTarget>, String> {
    tauri::async_runtime::spawn_blocking(bounty::manual_list).await.map_err(|e| e.to_string())?
}

/// Terminal.app with a shell in kali-bounty as hunter, through the guard (CONTRACTS §12.3).
#[tauri::command]
async fn bounty_open_shell() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(bounty::open_shell).await.map_err(|e| e.to_string())?
}

/// Terminal.app with the Claude copilot in hunter/ (CONTRACTS §12.3).
#[tauri::command]
async fn bounty_open_hunter() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(bounty::open_hunter).await.map_err(|e| e.to_string())?
}

/// The program page you saved; `text` stores a new copy first, `load` reads a public one from Intigriti (CONTRACTS §2.4).
#[tauri::command]
async fn bounty_page(handle: String, text: Option<String>, load: bool) -> Result<bounty::PageState, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::page(&handle, text.as_deref(), load)).await.map_err(|e| e.to_string())?
}

/// Which access-check sessions are set for the active program: header names only (CONTRACTS §13.4).
#[tauri::command]
async fn bounty_ac_status() -> Result<bounty::AcStatus, String> {
    tauri::async_runtime::spawn_blocking(bounty::ac_status).await.map_err(|e| e.to_string())?
}

/// Set account A's or B's session: `headers` go only to the CLI's stdin, never logged or returned.
#[tauri::command]
async fn bounty_ac_set_session(who: String, headers: String, markers: Vec<String>) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::ac_set_session(&who, headers, &markers)).await.map_err(|e| e.to_string())?
}

/// Set account A's or B's API key for these exact hosts (BE-57): `value` goes only to the CLI's stdin.
#[tauri::command]
async fn bounty_ac_set_key(who: String, header: String, hosts: Vec<String>, value: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::ac_set_key(&who, &header, &hosts, value)).await.map_err(|e| e.to_string())?
}

/// Take A's or B's session from the newest request whose answer shows `identify` (BE-37).
#[tauri::command]
async fn bounty_ac_session_from_flows(who: String, identify: String) -> Result<bounty::AcSetFromFlows, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::ac_session_from_flows(&who, &identify)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn bounty_ac_clear_session(who: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::ac_clear_session(&who)).await.map_err(|e| e.to_string())?
}

/// Requests made as account A that can be replayed (CONTRACTS §13.2).
#[tauri::command]
async fn bounty_ac_candidates(since_hours: f64) -> Result<Vec<bounty::AcCandidate>, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::ac_candidates(since_hours)).await.map_err(|e| e.to_string())?
}

/// Replay the picked requests as B and with no session, through the guard. One at a time.
#[tauri::command]
async fn bounty_ac_replay(app: AppHandle, ids: Vec<String>, unsafe_ids: Vec<String>, on_event: Channel<bounty::SyncEvent>,
                          state: State<'_, bounty::Bounty>) -> Result<(), String> {
    state.ac_replay(app, ids, unsafe_ids, on_event).await
}

#[tauri::command]
async fn bounty_ac_results() -> Result<Vec<bounty::AcResult>, String> {
    tauri::async_runtime::spawn_blocking(bounty::ac_results).await.map_err(|e| e.to_string())?
}

/// Findings, newest first; one program's or all (CONTRACTS §14.3).
#[tauri::command]
async fn bounty_findings(handle: Option<String>) -> Result<Vec<bounty::Finding>, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::findings(handle.as_deref())).await.map_err(|e| e.to_string())?
}

/// A new finding draft for `handle` from the template.
#[tauri::command]
async fn bounty_finding_new(slug: String, title: Option<String>, handle: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::finding_new(&slug, title.as_deref(), &handle)).await.map_err(|e| e.to_string())?
}

/// Open a finding's finding.md in the default text editor.
#[tauri::command]
async fn bounty_finding_open(id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::finding_open(&id)).await.map_err(|e| e.to_string())?
}

/// The running timer (or null) and today's total.
#[tauri::command]
async fn bounty_time_status() -> Result<bounty::TimeStatus, String> {
    tauri::async_runtime::spawn_blocking(bounty::time_status).await.map_err(|e| e.to_string())?
}

/// Start a timer for the guard's active program (stops a running one first).
#[tauri::command]
async fn bounty_time_start(app: AppHandle, note: Option<String>) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || bounty::time_start(note.as_deref())).await.map_err(|e| e.to_string())??;
    let _ = app.emit("bounty-time-updated", ());
    Ok(())
}

#[tauri::command]
async fn bounty_time_stop(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(bounty::time_stop).await.map_err(|e| e.to_string())??;
    let _ = app.emit("bounty-time-updated", ());
    Ok(())
}

/// Hours, findings, payouts and €/h per program over the last `since_days`.
#[tauri::command]
async fn bounty_time_report(since_days: f64) -> Result<bounty::TimeReport, String> {
    tauri::async_runtime::spawn_blocking(move || bounty::time_report(since_days)).await.map_err(|e| e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(term::Terminals::default())
        .manage(tools::Tools::default())
        .manage(bounty::Bounty::default())
        .invoke_handler(tauri::generate_handler![
            lab_status, vpn_files, connect, disconnect, set_target, add_vpn_file, start_lab, stop_lab,
            term_open, term_attach, term_popout, term_dock, term_write, term_resize, term_close,
            burp_status, open_burp, wireshark_status, watch_traffic, get_tool,
            claude_status, open_tutor,
            bounty_ranking, bounty_refresh, open_program,
            bounty_guard_status, bounty_use, bounty_guard_stop, bounty_open_burp, bounty_alert_state,
            bounty_set_application, bounty_manual_list, bounty_manual_add, bounty_program_load, bounty_open_shell, bounty_open_hunter,
            bounty_recon_list, bounty_scope_suggestions, bounty_scope_decide, bounty_recon_map, bounty_recon_exposures, bounty_recon_stop,
            bounty_ac_status, bounty_ac_set_session, bounty_ac_set_key, bounty_ac_session_from_flows, bounty_ac_clear_session, bounty_ac_candidates,
            bounty_ac_replay, bounty_ac_results,
            bounty_findings, bounty_finding_new, bounty_finding_open, bounty_page,
            bounty_time_status, bounty_time_start, bounty_time_stop, bounty_time_report
        ])
        .setup(|app| {
            bounty::spawn_timer(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Pop-out terminals must not outlive the app.
            if window.label() == "main" && matches!(event, WindowEvent::Destroyed) {
                window.app_handle().exit(0);
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
