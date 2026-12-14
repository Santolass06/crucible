#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod adapters;
mod command;
mod doctor;
mod error;
pub mod helper;
mod runner;
mod settings;
mod tools;

use serde::Serialize;
use settings::SettingsStore;

use crate::runner::JobRunner;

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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(SettingsStore::open_default())
        .manage(JobRunner::default())
        .invoke_handler(tauri::generate_handler![
            app_info,
            settings::get_settings,
            settings::set_safety_mode,
            settings::accept_terms,
            tools::list_tools,
            adapters::list_adapters,
            doctor::doctor,
            runner::run_job,
            runner::cancel_job
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("failed to start Crucible: {error}");
        std::process::exit(1);
    }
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
}
