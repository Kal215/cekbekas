//! Aturan baterai: `BAT-001` .. `BAT-006` (lihat `docs/FINDINGS.md` §1).
//!
//! Semua fungsi di sini murni: input data terparse + konteks tanggal, output
//! `Vec<Finding>`. Tidak ada I/O, sehingga bisa diuji dengan fixture nyata di CI.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::sources::battery_report::BatteryInfo;

/// Sumber nama bukti, dipakai di seluruh modul baterai.
pub const SOURCE_POWERCFG: &str = "powercfg-xml";

/// Ambang wear untuk `BAT-003`.
const WEAR_WARN_PERCENT: f64 = 30.0;
const WEAR_CRITICAL_PERCENT: f64 = 45.0;

/// Rata-rata siklus per tahun untuk laptop konsumen. Dipakai `BAT-001` sebagai
/// ekspektasi kasar, bukan kebenaran mutlak.
const EXPECTED_CYCLES_PER_YEAR: f64 = 250.0;

/// Konteks tanggal yang dibutuhkan aturan baterai.
#[derive(Debug, Clone, Copy)]
pub struct BatteryContext {
    /// Umur perangkat dalam tahun, dihitung dari tanggal rilis BIOS/seri.
    pub device_age_years: Option<f64>,
}

/// Jalankan semua aturan baterai.
#[must_use]
pub fn evaluate(battery: &BatteryInfo, ctx: BatteryContext) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_replaced(battery, ctx));
    out.extend(check_manufacture_date_missing(battery));
    out.extend(check_wear(battery));
    out.extend(check_over_design(battery));
    out
}

fn fmt_mwh(v: Option<u64>) -> String {
    v.map_or_else(|| "(tidak ada)".to_string(), |n| format!("{n} mWh"))
}

/// `BAT-001` — siklus tidak konsisten dengan umur dan wear.
fn check_replaced(battery: &BatteryInfo, ctx: BatteryContext) -> Option<Finding> {
    let cycles = battery.cycle_count?;
    let wear = battery.wear_percent()?;
    let age = ctx.device_age_years?;

    let expected = age * EXPECTED_CYCLES_PER_YEAR;
    // Kapasitas/siklus baterai jauh di bawah 2^52, jadi cast ke f64 eksak.
    #[allow(clippy::cast_precision_loss)]
    let suspicious = (cycles as f64) < 0.2 * expected && wear > 3.0;
    if !suspicious {
        return None;
    }

    Finding::builder(
        "BAT-001",
        ModuleId::Battery,
        Severity::Warn,
        format!(
            "Siklus baterai tidak konsisten dengan umur perangkat: {cycles} siklus \
             untuk perangkat berumur {age:.1} tahun (perkiraan wajar {expected:.0}), \
             sementara kapasitas sudah turun {wear:.2}%. Baterai kemungkinan sudah \
             diganti, atau penghitung siklusnya pernah di-reset."
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "CycleCount",
        cycles.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "WearPercent",
        format!("{wear:.2}"),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "DeviceAgeYears",
        format!("{age:.1}"),
    ))
    .how_to_verify(
        "Jalankan `powercfg /batteryreport`, buka file HTML-nya, catat Cycle Count \
         dan Full Charge Capacity. Bandingkan dengan tanggal rilis BIOS \
         (`wmic bios get releasedate`) dan tanggal instal Windows (`systeminfo`). \
         Lalu buka penutup bawah laptop: cek label baterai (tanggal produksi, part \
         number) dan apakah ada bekas lem atau stiker toko.",
    )
    .false_positive(
        "Laptop yang selalu terpasang charger dan hampir tidak pernah memakai \
         baterai bisa melaporkan siklus sangat rendah. Penggantian baterai resmi \
         juga menghasilkan pola ini, dan itu bukan kerusakan.",
    )
    .escalate_if(&["BAT-002", "BAT-003", "IDN-001"])
    .build()
    .ok()
}

/// `BAT-002` — tanggal produksi kosong.
fn check_manufacture_date_missing(battery: &BatteryInfo) -> Option<Finding> {
    let date = battery.manufacture_date.as_deref()?;
    if !date.trim().is_empty() {
        return None;
    }
    // Tanpa manufacturer/serial, field kosong tidak bisa dianggap aneh.
    let has_identity = battery
        .manufacturer
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || battery
            .serial_number
            .as_deref()
            .is_some_and(|s| !s.is_empty());
    if !has_identity {
        return None;
    }

    Finding::builder(
        "BAT-002",
        ModuleId::Battery,
        Severity::Notice,
        "Baterai tidak melaporkan tanggal produksi walaupun produsen dan nomor \
         serinya terisi. Ini pola yang sering muncul pada BMS pengganti.",
    )
    .confidence(Confidence::Low)
    .evidence(Evidence::new(SOURCE_POWERCFG, "ManufactureDate", "").with_note("kosong"))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "Manufacturer",
        battery.manufacturer.clone().unwrap_or_default(),
    ))
    .how_to_verify(
        "Buka file HTML hasil `powercfg /batteryreport` dan lihat baris \
         Manufacture Date pada bagian baterai. Baterai original hampir selalu \
         mengisi field ini; kalau kosong, cocokkan dengan label fisik baterai \
         setelah penutup bawah dibuka.",
    )
    .false_positive(
        "Beberapa firmware OEM memang tidak mengisi field ini. Pada unit Xiaomi/Redmi \
         hal ini normal, sehingga temuan ini hanya bernilai Notice dan tidak boleh \
         dijadikan dasar menuduh baterai palsu.",
    )
    .escalate_if(&["BAT-001"])
    .build()
    .ok()
}

/// `BAT-003` — wear level.
fn check_wear(battery: &BatteryInfo) -> Option<Finding> {
    let wear = battery.wear_percent()?;
    let severity = if wear >= WEAR_CRITICAL_PERCENT {
        Severity::Critical
    } else if wear >= WEAR_WARN_PERCENT {
        Severity::Warn
    } else if wear >= 10.0 {
        Severity::Notice
    } else {
        return None;
    };

    let health = battery.health_percent().unwrap_or(100.0);
    Finding::builder(
        "BAT-003",
        ModuleId::Battery,
        severity,
        format!(
            "Kapasitas baterai tinggal {health:.2}% dari desain (wear {wear:.2}%). \
             Desain {} vs kapasitas penuh sekarang {}.",
            fmt_mwh(battery.design_capacity_mwh),
            fmt_mwh(battery.full_charge_capacity_mwh)
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "DesignCapacity",
        fmt_mwh(battery.design_capacity_mwh),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "FullChargeCapacity",
        fmt_mwh(battery.full_charge_capacity_mwh),
    ))
    .how_to_verify(
        "Angka yang sama bisa dilihat di Windows Settings → System → Power & battery, \
         atau di file HTML `powercfg /batteryreport` pada baris Design Capacity dan \
         Full Charge Capacity.",
    )
    .false_positive(
        "Kalibrasi BMS bisa melenceng dan membuat angka wear terlihat lebih buruk \
         dari kondisi sel sebenarnya; 2–3 siklus penuh biasanya mengoreksinya.",
    )
    .escalate_if(&["BAT-006"])
    .build()
    .ok()
}

/// `BAT-004` — full charge melebihi desain.
fn check_over_design(battery: &BatteryInfo) -> Option<Finding> {
    let design = battery.design_capacity_mwh?;
    let full = battery.full_charge_capacity_mwh?;
    // Kapasitas baterai < 2^52 mWh, jadi cast ke f64 eksak.
    #[allow(clippy::cast_precision_loss)]
    let over = design != 0 && (full as f64) > (design as f64) * 1.02;
    if !over {
        return None;
    }

    Finding::builder(
        "BAT-004",
        ModuleId::Battery,
        Severity::Notice,
        format!(
            "Baterai melaporkan kapasitas penuh ({full} mWh) lebih besar dari \
             kapasitas desain ({design} mWh). Indikasi BMS tidak original atau \
             kalibrasi rusak."
        ),
    )
    .confidence(Confidence::Low)
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "DesignCapacity",
        design.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "FullChargeCapacity",
        full.to_string(),
    ))
    .how_to_verify(
        "Lihat kedua angka di `powercfg /batteryreport`. Kapasitas penuh di atas \
         desain hanya bisa dilaporkan oleh BMS yang tidak dikalibrasi pabrik.",
    )
    .false_positive("Sebagian BMS memang melaporkan sedikit di atas desain saat sel masih baru.")
    .build()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::battery_report;

    const REAL: &str = include_str!("../../../../fixtures/battery-report.xml");

    fn real_battery() -> BatteryInfo {
        battery_report::parse(REAL)
            .unwrap()
            .primary()
            .unwrap()
            .clone()
    }

    #[test]
    fn real_machine_reports_replaced_battery() {
        let findings = evaluate(
            &real_battery(),
            BatteryContext {
                device_age_years: Some(5.5),
            },
        );
        let bat1 = findings
            .iter()
            .find(|f| f.id() == "BAT-001")
            .expect("BAT-001 harus muncul");
        assert_eq!(bat1.severity(), Severity::Warn);
        assert_eq!(bat1.confidence(), Confidence::Medium);
        assert!(bat1.claim().contains("1 siklus"), "claim: {}", bat1.claim());
    }

    #[test]
    fn no_replaced_finding_without_age_context() {
        let findings = evaluate(
            &real_battery(),
            BatteryContext {
                device_age_years: None,
            },
        );
        assert!(
            !findings.iter().any(|f| f.id() == "BAT-001"),
            "tanpa umur perangkat, tidak boleh menuduh baterai diganti"
        );
    }

    #[test]
    fn healthy_battery_yields_no_wear_finding() {
        let b = BatteryInfo {
            design_capacity_mwh: Some(50_000),
            full_charge_capacity_mwh: Some(49_000),
            cycle_count: Some(300),
            ..BatteryInfo::default()
        };
        let findings = evaluate(
            &b,
            BatteryContext {
                device_age_years: Some(1.2),
            },
        );
        assert!(findings.is_empty(), "got {findings:?}");
    }

    #[test]
    fn heavy_wear_escalates_to_critical() {
        let b = BatteryInfo {
            design_capacity_mwh: Some(50_000),
            full_charge_capacity_mwh: Some(20_000),
            ..BatteryInfo::default()
        };
        let findings = evaluate(
            &b,
            BatteryContext {
                device_age_years: None,
            },
        );
        let f = findings.iter().find(|f| f.id() == "BAT-003").unwrap();
        assert_eq!(f.severity(), Severity::Critical);
    }

    #[test]
    fn empty_manufacture_date_needs_identity_to_fire() {
        let no_identity = BatteryInfo {
            manufacture_date: Some(String::new()),
            ..BatteryInfo::default()
        };
        assert!(!evaluate(
            &no_identity,
            BatteryContext {
                device_age_years: None
            }
        )
        .iter()
        .any(|f| f.id() == "BAT-002"));

        let with_identity = BatteryInfo {
            manufacture_date: Some(String::new()),
            manufacturer: Some("TIMI".into()),
            ..BatteryInfo::default()
        };
        assert!(evaluate(
            &with_identity,
            BatteryContext {
                device_age_years: None
            }
        )
        .iter()
        .any(|f| f.id() == "BAT-002"));
    }

    #[test]
    fn over_design_capacity_is_flagged() {
        let b = BatteryInfo {
            design_capacity_mwh: Some(40_000),
            full_charge_capacity_mwh: Some(42_000),
            ..BatteryInfo::default()
        };
        let findings = evaluate(
            &b,
            BatteryContext {
                device_age_years: None,
            },
        );
        assert!(findings.iter().any(|f| f.id() == "BAT-004"));
    }
}
