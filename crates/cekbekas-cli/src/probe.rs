//! Probe langsung ke mesin. Hanya jalan di Windows; di sistem lain tetap bisa
//! dikompilasi dan mengembalikan status "tidak tersedia", sehingga CI Linux
//! tidak perlu `cfg` khusus.

use crate::report::{Machine, ModuleSection, Report};
use cekbekas_core::model::{ModuleId, ModuleReport, ModuleStatus};
use cekbekas_core::rules::battery::{self, BatteryContext};
use cekbekas_core::sources::battery_report;
use std::process::{Command, ExitCode};

pub fn run_all(args: &[String]) -> ExitCode {
    let mut age_years: Option<f64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--age-years" => {
                i += 1;
                age_years = args.get(i).and_then(|s| s.parse().ok());
            }
            "--redact" => {}
            other => {
                eprintln!("argumen tidak dikenal: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let machine = read_machine();
    let modules = vec![battery_probe(age_years), identity_probe(&machine)];

    let r = Report::new(crate::now_rfc3339_pub(), machine, modules);
    print!("{}", r.render_text());
    ExitCode::SUCCESS
}

fn battery_probe(age_years: Option<f64>) -> ModuleSection {
    match battery_report_from_powercfg() {
        Ok(xml) => match battery_report::parse(&xml) {
            Ok(parsed) => {
                let Some(info) = parsed.primary() else {
                    return ModuleSection::from_report(&ModuleReport::unavailable(
                        ModuleId::Battery,
                        "laporan powercfg tidak memuat baterai (desktop?)",
                    ));
                };
                let findings = battery::evaluate(
                    info,
                    BatteryContext {
                        device_age_years: age_years,
                    },
                );
                ModuleSection::from_report(&ModuleReport::new(
                    ModuleId::Battery,
                    ModuleStatus::Ok,
                    findings,
                ))
            }
            Err(e) => ModuleSection::from_report(&ModuleReport::new(
                ModuleId::Battery,
                ModuleStatus::Partial {
                    missing: vec![format!("parse: {e}")],
                },
                Vec::new(),
            )),
        },
        Err(reason) => ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Battery,
            ModuleStatus::NeedsAdmin { reason },
            Vec::new(),
        )),
    }
}

fn battery_report_from_powercfg() -> Result<String, String> {
    if !cfg!(windows) {
        return Err("powercfg hanya ada di Windows".to_string());
    }
    let dir = std::env::temp_dir();
    let path = dir.join(format!("cekbekas-batt-{}.xml", std::process::id()));
    let out = Command::new("powercfg")
        .args(["/batteryreport", "/xml", "/output"])
        .arg(&path)
        .output()
        .map_err(|e| format!("gagal menjalankan powercfg: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "powercfg gagal: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let xml = std::fs::read_to_string(&path).map_err(|e| format!("laporan tidak terbaca: {e}"))?;
    let _ = std::fs::remove_file(&path);
    Ok(xml)
}

fn identity_probe(machine: &Machine) -> ModuleSection {
    // Di v0.1 identitas hanya mengisi header laporan; aturan IDN-* menyusul.
    let status = if machine.model.is_empty() {
        ModuleStatus::NeedsAdmin {
            reason: "WMI memerlukan akses yang tidak tersedia di proses ini".to_string(),
        }
    } else {
        ModuleStatus::Partial {
            missing: vec!["aturan IDN-001..005 belum diimplementasikan".to_string()],
        }
    };
    ModuleSection::from_report(&ModuleReport::new(ModuleId::Identity, status, Vec::new()))
}

fn wmic(args: &[&str]) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command"])
        .arg(args.join(" "))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_machine() -> Machine {
    Machine {
        manufacturer: wmic(&["(Get-CimInstance Win32_ComputerSystem).Manufacturer"])
            .unwrap_or_default(),
        model: wmic(&["(Get-CimInstance Win32_ComputerSystem).Model"]).unwrap_or_default(),
        bios_version: wmic(&["(Get-CimInstance Win32_BIOS).SMBIOSBIOSVersion"]).unwrap_or_default(),
        bios_date: wmic(&["(Get-CimInstance Win32_BIOS).ReleaseDate"]).unwrap_or_default(),
        os_caption: wmic(&["(Get-CimInstance Win32_OperatingSystem).Caption"]).unwrap_or_default(),
        os_build: wmic(&["(Get-CimInstance Win32_OperatingSystem).Version"]).unwrap_or_default(),
        os_install_date: wmic(&["(Get-CimInstance Win32_OperatingSystem).InstallDate"])
            .unwrap_or_default(),
    }
}
