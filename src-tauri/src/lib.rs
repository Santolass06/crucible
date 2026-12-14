#![forbid(unsafe_code)]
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
        .manage(SettingsStore::open_default())
        .manage(JobRunner::default())
        .invoke_handler(tauri::generate_handler![
            app_info,
            settings::get_settings,
            settings::set_safety_mode,
            settings::accept_terms,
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
