#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod about;
mod adapters;
pub mod arsenal;
pub mod arsenal_templates;
pub mod audit;
pub mod ble;
pub mod cameradar;
mod command;
pub mod cve;
pub mod data;
mod doctor;
mod error;
pub mod geomac;
pub mod helper;
pub mod hydra;
pub mod jobs;
pub mod lab;
pub mod lab_content;
pub mod lab_package;
pub mod lan;
pub mod msf;
pub mod msf_lab;
pub mod nmap;
pub mod nuclei;
pub mod report;
mod runner;
mod settings;
pub mod storage;
pub mod terminal;
mod tools;
pub mod updates;
pub mod wifi;

use std::sync::Arc;

use serde::Serialize;
use settings::{Settings, SettingsStore};

pub use settings::SafetyMode;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::error::AppError;
use crate::runner::JobRunner;
use crate::storage::{JobRecord, Project, SearchHit, Store};
use crate::terminal::{TerminalEvent, TerminalEventSink, TerminalManager};

#[derive(Debug, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub license: &'static str,
    pub arch: &'static str,
    pub os: &'static str,
    pub terms_version: &'static str,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "Crucible",
        version: env!("CARGO_PKG_VERSION"),
        license: "GPL-3.0",
        arch: std::env::consts::ARCH,
        os: std::env::consts::OS,
        terms_version: settings::TERMS_VERSION,
    }
}

pub(crate) struct TauriTerminalSink {
    app: AppHandle,
}

impl TauriTerminalSink {
    pub(crate) fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl TerminalEventSink for TauriTerminalSink {
    fn emit(&self, event: TerminalEvent) {
        if let Err(error) = self.app.emit("terminal-event", event) {
            eprintln!("failed to emit terminal event: {error}");
        }
    }
}

#[tauri::command]
fn terminal_open(
    app: AppHandle,
    manager: State<'_, TerminalManager>,
    cols: u16,
    rows: u16,
) -> Result<String, AppError> {
    manager.open(cols, rows, Arc::new(TauriTerminalSink::new(app)))
}

#[tauri::command]
fn terminal_write(
    manager: State<'_, TerminalManager>,
    session_id: String,
    data: String,
) -> Result<(), AppError> {
    manager.write(&session_id, &data)
}

#[tauri::command]
fn terminal_resize(
    manager: State<'_, TerminalManager>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), AppError> {
    manager.resize(&session_id, cols, rows)
}

#[tauri::command]
fn terminal_close(manager: State<'_, TerminalManager>, session_id: String) -> Result<(), AppError> {
    manager.close(&session_id)
}

#[tauri::command]
fn msf_console_open(
    app: AppHandle,
    manager: State<'_, TerminalManager>,
    profile: String,
    cols: u16,
    rows: u16,
) -> Result<String, AppError> {
    let binary = tools::resolve_binary("msfconsole")?;
    msf::open_console_with_binary(
        manager.inner(),
        &binary,
        &profile,
        cols,
        rows,
        Arc::new(TauriTerminalSink::new(app)),
    )
}

#[tauri::command]
fn list_projects(store: State<'_, Store>) -> Result<Vec<Project>, AppError> {
    store.list_projects()
}

#[tauri::command]
fn create_project(
    store: State<'_, Store>,
    name: String,
    scope: String,
) -> Result<Project, AppError> {
    store.create_project(&name, &scope)
}

#[tauri::command]
fn set_active_project(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    project_id: String,
) -> Result<Settings, AppError> {
    store
        .get_project(&project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    settings::set_active_project(settings, project_id)
}

#[tauri::command]
fn list_jobs(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<JobRecord>, AppError> {
    store.list_jobs(project_id.as_deref(), limit.unwrap_or(20))
}

#[tauri::command]
fn job_output(
    store: State<'_, Store>,
    job_id: String,
    tail: Option<usize>,
) -> Result<String, AppError> {
    store
        .get_job(&job_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown job: {job_id}")))?;
    jobs::read_job_tail(store.inner(), &job_id, tail)
}

#[tauri::command]
fn job_stdout(
    store: State<'_, Store>,
    job_id: String,
    limit: Option<usize>,
) -> Result<String, AppError> {
    store
        .get_job(&job_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown job: {job_id}")))?;
    jobs::read_job_stdout(store.inner(), &job_id, limit.unwrap_or(8 * 1024 * 1024))
}

#[tauri::command]
fn export_job(store: State<'_, Store>, job_id: String, format: String) -> Result<String, AppError> {
    let record = store
        .get_job(&job_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown job: {job_id}")))?;
    jobs::export_job(store.inner(), &record, &format).map(|path| path.display().to_string())
}

#[tauri::command]
fn search(
    store: State<'_, Store>,
    query: String,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<SearchHit>, AppError> {
    store.search(&query, project_id.as_deref(), limit.unwrap_or(20))
}

#[tauri::command]
async fn search_reindex(store: State<'_, Store>) -> Result<usize, AppError> {
    let reports = tools::detect_all().await;
    store.reindex_tools(&reports)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = match tauri::Builder::default()
        .setup(|app| {
            let store =
                Store::open_default().map_err(|error| std::io::Error::other(error.message))?;
            let cleanup_store = store.clone();
            std::thread::spawn(move || lab::cleanup_orphans_best_effort(&cleanup_store));
            app.manage(store);
            app.manage(TerminalManager::new());
            Ok(())
        })
        .manage(SettingsStore::open_default())
        .manage(JobRunner::default())
        .manage(cve::CveGate::default())
        .manage(audit::AuditGate::default())
        .manage(wifi::WifiState::new())
        .manage(msf_lab::MsfLabState::new())
        .manage(ble::BleState::new())
        .invoke_handler(tauri::generate_handler![
            app_info,
            about::about_documents,
            updates::app_update_check,
            updates::update_signing_key,
            settings::get_settings,
            settings::set_safety_mode,
            settings::set_ble_privacy_level,
            settings::set_lab_package_policy,
            settings::set_language,
            settings::accept_terms,
            doctor::doctor,
            nmap::nmap_profiles,
            nmap::nmap_plan,
            nuclei::nuclei_plan,
            nuclei::nuclei_parse_jsonl,
            lan::lan_discover,
            arsenal::arsenal_search,
            arsenal::arsenal_list,
            arsenal::arsenal_import,
            arsenal_templates::arsenal_templates,
            arsenal_templates::arsenal_plan,
            arsenal_templates::arsenal_run,
            arsenal_templates::arsenal_runs,
            hydra::hydra_services,
            hydra::hydra_plan,
            hydra::hydra_parse_output,
            cameradar::cameradar_plan,
            cameradar::cameradar_parse_output,
            cameradar::cameradar_export,
            report::report_build,
            cve::cve_pack,
            cve::cve_run,
            cve::cve_runs,
            cve::cve_pack_update_preview,
            cve::cve_pack_update_install,
            cve::cve_pack_update_reset,
            data::data_inventory,
            data::data_delete_all,
            audit::audit_scope,
            audit::audit_start,
            audit::audit_scan,
            audit::audit_get,
            audit::audit_list,
            audit::audit_delete,
            audit::audit_report,
            audit::audit_retest,
            wifi::wifi_inventory,
            wifi::wifi_select_adapter,
            wifi::wifi_status,
            wifi::wifi_start,
            wifi::wifi_monitor,
            wifi::wifi_scan,
            wifi::wifi_probe,
            wifi::wifi_capture,
            wifi::wifi_deauth,
            wifi::wifi_wps,
            wifi::wifi_mac,
            wifi::wifi_stop,
            wifi::wifi_recover,
            wifi::handshake_import,
            wifi::handshake_list,
            wifi::handshake_verify,
            wifi::handshake_rename,
            wifi::handshake_export,
            wifi::handshake_delete,
            wifi::wordlist_list,
            wifi::wordlist_import,
            wifi::wordlist_generate,
            wifi::wordlist_preview,
            wifi::wordlist_delete,
            wifi::crack_start,
            wifi::crack_cancel,
            wifi::crack_runs,
            terminal_open,
            terminal_write,
            terminal_resize,
            terminal_close,
            msf_console_open,
            msf::msf_presets,
            msf::msf_modules,
            msf::msf_sessions,
            msf::msf_module_install,
            msf::msf_module_list,
            msf::msf_module_remove,
            msf::msfvenom_options,
            msf::msfvenom_plan,
            msf::msfvenom_run,
            msf::msfvenom_verify,
            msf::msfvenom_payloads,
            msf_lab::msf_lab_exercises,
            msf_lab::msf_lab_start,
            msf_lab::msf_lab_sessions,
            msf_lab::msf_lab_save_transcript,
            msf_lab::msf_lab_reset,
            msf_lab::msf_lab_replay,
            lab::lab_catalog,
            lab::lab_detail,
            lab::lab_image_plan,
            lab::lab_image_pull,
            lab::lab_start,
            lab::lab_sessions,
            lab::lab_session,
            lab::lab_stop,
            lab::lab_restart,
            lab::lab_reset,
            lab::lab_replay,
            lab::lab_run_exploit,
            lab::lab_probe_isolation,
            lab::lab_cleanup,
            lab::lab_save_transcript,
            lab::lab_mark_progress,
            lab::lab_shell_open,
            lab::lab_acknowledge_media,
            lab_package::lab_packages,
            lab_package::lab_trusted_keys,
            lab_package::lab_signing_identity,
            lab_package::lab_author_create,
            lab_package::lab_author_save_file,
            lab_package::lab_export_package,
            lab_package::lab_package_preview,
            lab_package::lab_package_import,
            lab_package::lab_package_remove,
            ble::ble_status,
            ble::ble_scan_start,
            ble::ble_scan_stop,
            ble::ble_devices,
            ble::ble_device_detail,
            ble::ble_purge_history,
            ble::ble_model_lookup,
            ble::ble_model_search,
            ble::ble_model_catalog,
            ble::ble_filter_check,
            ble::ble_gatt_explore,
            ble::ble_sim_gatt_explore,
            ble::ble_sim_start,
            ble::ble_sim_stop,
            ble::ble_lab_focus,
            ble::ble_lab_release,
            ble::ble_lab_state,
            ble::ble_cancel,
            ble::ble_verify,
            ble::ble_sim_verify,
            ble::ble_runs,
            ble::ble_run,
            ble::ble_hfp_diagnostics,
            ble::ble_hfp_start,
            ble::ble_hfp_stop,
            ble::ble_hfp_state,
            ble::ble_hfp_recordings,
            ble::ble_hfp_delete,
            ble::ble_hfp_upload,
            geomac::geomac_pins,
            geomac::geomac_add_pin,
            geomac::geomac_delete_pin,
            geomac::geomac_import_json,
            geomac::geomac_export,
            geomac::geomac_wloc_lookup,
            list_projects,
            create_project,
            set_active_project,
            list_jobs,
            job_output,
            job_stdout,
            export_job,
            search,
            search_reindex,
            runner::run_job,
            runner::cancel_job
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(error) => {
            eprintln!("failed to start Crucible: {error}");
            std::process::exit(1);
        }
    };
    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            app_handle.state::<TerminalManager>().close_all();
            app_handle.state::<ble::BleState>().stop_scan();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_info_carries_the_current_terms_version() {
        let info = app_info();
        assert_eq!(info.name, "Crucible");
        assert_eq!(info.license, "GPL-3.0");
        assert_eq!(info.terms_version, settings::TERMS_VERSION);
        assert!(!info.terms_version.is_empty());
    }

    fn median(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(|left, right| left.total_cmp(right));
        samples[samples.len() / 2]
    }

    fn record(samples: &mut Vec<f64>, start: std::time::Instant) {
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }

    #[test]
    #[ignore = "manual benchmark"]
    fn bench_backend_commands() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("bench runtime");
        let store = SettingsStore::open_default();

        let mut settings = Vec::new();
        for _ in 0..200 {
            let start = std::time::Instant::now();
            let loaded = store.get().expect("settings");
            std::hint::black_box(loaded);
            record(&mut settings, start);
        }

        tools::clear_version_cache();
        for spec in tools::TOOL_SPECS {
            let start = std::time::Instant::now();
            let report = runtime.block_on(tools::detect_tool(spec));
            println!(
                "tool {} {:.3} ms installed={} version={:?}",
                spec.id,
                start.elapsed().as_secs_f64() * 1000.0,
                report.installed,
                report.version
            );
        }

        tools::clear_version_cache();
        let start = std::time::Instant::now();
        let cold_tools = runtime.block_on(tools::detect_all());
        let cold_tools_ms = start.elapsed().as_secs_f64() * 1000.0;
        std::hint::black_box(&cold_tools);
        let mut tool_samples = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let reports = runtime.block_on(tools::detect_all());
            std::hint::black_box(&reports);
            record(&mut tool_samples, start);
        }

        let _ = runtime.block_on(adapters::collect_adapters());
        let mut adapter_samples = Vec::new();
        for _ in 0..10 {
            let start = std::time::Instant::now();
            let adapters = runtime.block_on(adapters::collect_adapters());
            std::hint::black_box(&adapters);
            record(&mut adapter_samples, start);
        }

        tools::clear_version_cache();
        let start = std::time::Instant::now();
        let cold_doctor = runtime.block_on(doctor::build_report()).expect("doctor");
        let cold_doctor_ms = start.elapsed().as_secs_f64() * 1000.0;
        std::hint::black_box(&cold_doctor);
        let mut doctor_samples = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let report = runtime.block_on(doctor::build_report()).expect("doctor");
            std::hint::black_box(&report);
            record(&mut doctor_samples, start);
        }

        println!("settings.get median {:.4} ms", median(settings));
        println!("tools.detect_all cold {:.3} ms", cold_tools_ms);
        println!(
            "tools.detect_all warm median {:.3} ms",
            median(tool_samples)
        );
        println!("adapters.collect median {:.3} ms", median(adapter_samples));
        println!("doctor.build_report cold {:.3} ms", cold_doctor_ms);
        println!(
            "doctor.build_report warm median {:.3} ms",
            median(doctor_samples)
        );
    }
}
