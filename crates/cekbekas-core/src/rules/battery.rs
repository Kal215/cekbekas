//! Aturan baterai: `BAT-001` .. `BAT-006` (lihat `docs/FINDINGS.md` §1).
//!
//! Semua fungsi di sini murni: input data terparse + konteks tanggal, output
//! `Vec<Finding>`. Tidak ada I/O, sehingga bisa diuji dengan fixture nyata di CI.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::sources::battery_report::{BatteryInfo, BatteryReport};

/// Sumber nama bukti, dipakai di seluruh modul baterai.
pub const SOURCE_POWERCFG: &str = "powercfg-xml";

/// Ambang wear untuk `BAT-003`.
const WEAR_WARN_PERCENT: f64 = 30.0;
const WEAR_CRITICAL_PERCENT: f64 = 45.0;

/// Rata-rata siklus per tahun untuk laptop konsumen. Dipakai `BAT-001` sebagai
/// ekspektasi kasar, bukan kebenaran mutlak.
const EXPECTED_CYCLES_PER_YEAR: f64 = 250.0;

/// Ambang lonjakan kapasitas yang dianggap "baterai diganti" pada `BAT-005`.
///
/// 8%: kalibrasi BMS bisa menggeser angka 2–5%, tapi lompatan lebih besar dari
/// itu dalam hitungan hari dan tidak kembali lagi menandakan sel/BMS berbeda.
const CAPACITY_JUMP_PERCENT: f64 = 8.0;

/// Konteks tanggal yang dibutuhkan aturan baterai.
#[derive(Debug, Clone, Copy, Default)]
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

/// Jalankan aturan yang butuh seluruh laporan (riwayat), bukan satu baterai.
///
/// Dipisah dari [`evaluate`] karena datanya beda kelas: `BAT-001..004` hanya
/// butuh kondisi sekarang, sedangkan `BAT-005..006` butuh deret waktu. Memaksa
/// keduanya satu pintu akan membuat pemanggil harus selalu menyediakan riwayat,
/// padahal laporan lama/terpotong belum tentu punya.
#[must_use]
pub fn evaluate_history(report: &BatteryReport) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_history_change(report));
    out.extend(check_measured_runtime(report));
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

/// `BAT-005` — riwayat kapasitas menunjukkan baterai diganti.
///
/// Dua pemicu, sengaja dipisah tingkat keyakinannya:
///
/// 1. `BatteryChanged=1` — Windows sendiri mencatatnya. Bukan inferensi.
/// 2. Lonjakan `FullChargeCapacity` > 8% ke atas dan tidak kembali. Ini
///    inferensi dari deret waktu, karena sel yang sama tidak menambah kapasitas.
fn check_history_change(report: &BatteryReport) -> Option<Finding> {
    // Pemicu 1: flag eksplisit dari Windows. Tidak butuh ambang apa pun.
    if let Some(entry) = report.battery_changed_entries().first() {
        let when = entry.start_date().unwrap_or("(tanggal tidak terbaca)");
        return Finding::builder(
            "BAT-005",
            ModuleId::Battery,
            Severity::Warn,
            format!(
                "Windows mencatat sendiri bahwa baterai diganti pada {when}. Ini catatan \
                 sistem, bukan perkiraan dari tanggal: BMS melaporkan pergantian, lalu \
                 Windows menyimpannya di riwayat laporan baterai."
            ),
        )
        .confidence(Confidence::High)
        .evidence(Evidence::new(
            SOURCE_POWERCFG,
            "History.BatteryChanged",
            "1",
        ))
        .evidence(Evidence::new(SOURCE_POWERCFG, "History.StartDate", when))
        .evidence(Evidence::new(
            SOURCE_POWERCFG,
            "Battery.SerialNumber",
            report
                .primary()
                .and_then(|b| b.serial_number.clone())
                .unwrap_or_default(),
        ))
        .how_to_verify(
            "Buka file XML hasil `powercfg /batteryreport /xml`, cari blok <History>, lalu \
             cari atribut BatteryChanged=\"1\". Baris itu berasal dari Windows sendiri — \
             tidak ada alat pihak ketiga yang bisa memunculkannya kalau firmware tidak \
             melaporkannya.",
        )
        .false_positive(
            "Baterai dicabut lalu dipasang kembali (misal saat servis layar atau \
             pembersihan) juga bisa memicu flag ini tanpa baterai benar-benar baru.",
        )
        .escalate_if(&["BAT-002", "IDN-001"])
        .build()
        .ok();
    }

    // Pemicu 2: lonjakan kapasitas yang tidak wajar antar jendela riwayat.
    let (lo, hi) = report.capacity_swing_mwh()?;
    if hi == 0 || lo == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let jump = ((hi - lo) as f64) * 100.0 / (lo as f64);
    if jump < CAPACITY_JUMP_PERCENT {
        return None;
    }

    // Cari tanggal lonjakan untuk ditampilkan, supaya pembaca bisa menunjuk
    // jendela waktu yang spesifik instead of "entah kapan".
    let mut peak: Option<(&str, u64)> = None;
    for e in &report.history {
        let Some(cap) = e.full_charge_capacity_mwh else {
            continue;
        };
        if cap == hi {
            peak = Some((e.start_date().unwrap_or("(tanpa tanggal)"), cap));
            break;
        }
    }
    let (when, cap) = peak?;

    Finding::builder(
        "BAT-005",
        ModuleId::Battery,
        Severity::Notice,
        format!(
            "Kapasitas penuh yang dilaporkan naik dari {lo} mWh ke {hi} mWh dalam \
             riwayat pemakaian (lonjakan {jump:.1}%). Sel yang sama tidak bisa \
             bertambah kapasitas, jadi angka ini menandakan baterai atau BMS \
             pernah diganti di antara kedua pencatatan."
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "History.FullChargeCapacity.min",
        lo.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "History.FullChargeCapacity.max",
        format!("{cap} (pada {when})"),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "History.Entries",
        report.history.len().to_string(),
    ))
    .how_to_verify(
        "Jalankan `powercfg /batteryreport /xml`, buka blok <History>, lalu bandingkan \
         atribut FullChargeCapacity antar HistoryEntry secara berurutan. Lonjakan ke \
         atas hanya mungkin terjadi kalau sel atau BMS berbeda dari sebelumnya.",
    )
    .false_positive(
        "Kalibrasi ulang BMS bisa menggeser kapasitas laporan beberapa persen ke atas. \
         Karena itu temuan ini hanya Notice dan ambangnya 8%, bukan 2%.",
    )
    .escalate_if(&["BAT-002", "IDN-001"])
    .build()
    .ok()
}

/// `BAT-006` — runtime nyata (terukur) jauh di bawah yang dijanjikan kapasitas.
///
/// **Koreksi definisi.** `docs/FINDINGS.md` versi awal mendefinisikan `BAT-006`
/// dari blok `<RuntimeEstimates>`. Setelah membaca fixture nyata, itu tidak bisa
/// dipertanggungjawabkan: `ActiveRuntime` di blok tersebut bernilai `P16DT7H54M39S`
/// (16 hari) untuk laptop 44 Wh, artinya Windows memproyeksikan waktu bertahan
/// saat idle/standby dari kapasitas — bukan mengukur pemakaian. Membandingkan
/// angka itu dengan kapasitas hanya mengulang aritmetika yang sama, melingkar.
///
/// Yang benar-benar terukur ada di `<EnergyDrains>`: tiap entri mencatat
/// `StartChargeCapacity`, `EndChargeCapacity`, dan dua timestamp. Dari selisih
/// itu kita mendapat daya nyata (mW) dan bisa menghitung berapa jam baterai ini
/// benar-benar bertahan pada beban tersebut.
fn check_measured_runtime(report: &BatteryReport) -> Option<Finding> {
    let battery = report.primary()?;
    let full = battery.full_charge_capacity_mwh?;

    // Ambil sesi drain yang cukup panjang untuk dipercaya: minimal 5 menit dan
    // minimal 1% kapasitas, supaya pembulatan BMS tidak mendominasi.
    let mut rates_mw: Vec<f64> = Vec::new();
    for d in &report.drains {
        let (Some(start), Some(end)) = (d.start.as_deref(), d.end.as_deref()) else {
            continue;
        };
        let (Some(c0), Some(c1)) = (d.start_charge_mwh, d.end_charge_mwh) else {
            continue;
        };
        let Some(secs) = seconds_between(start, end) else {
            continue;
        };
        if secs < 300 || c0 <= c1 {
            continue;
        }
        let dropped = c0 - c1;
        if dropped * 100 < full {
            continue; // < 1% kapasitas
        }
        #[allow(clippy::cast_precision_loss)]
        let mw = (dropped as f64) * 3_600_000.0 / (secs as f64);
        // Abaikan laju yang tidak masuk akal (mis. entri sintetis 0 detik).
        if (500.0..=120_000.0).contains(&mw) {
            rates_mw.push(mw);
        }
    }
    if rates_mw.is_empty() {
        return None;
    }
    rates_mw.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = rates_mw[rates_mw.len() / 2];
    if median <= 0.0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let hours = (full as f64) / median;

    // 1,5 jam pada beban di bawah 20 W. Laptop 44 Wh yang sehat bertahan 4–8 jam
    // pada beban ringan; di bawah 1,5 jam berarti selnya sudah tidak menyimpan.
    if hours >= 1.5 || median >= 20_000.0 {
        return None;
    }

    Finding::builder(
        "BAT-006",
        ModuleId::Battery,
        Severity::Warn,
        format!(
            "Dari riwayat pemakaian nyata, baterai ini menarik daya {:.1} W dan hanya \
             akan bertahan {hours:.1} jam pada kapasitas penuh {full} mWh. Kapasitas \
             yang dilaporkan terlihat wajar, tetapi daya tahan sebenarnya jauh lebih \
             pendek daripada yang dijanjikan angka itu.",
            median / 1000.0
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "EnergyDrains.sessions",
        rates_mw.len().to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "EnergyDrains.power_mw_median",
        format!("{median:.0}"),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "FullChargeCapacity",
        format!("{full} mWh"),
    ))
    .evidence(Evidence::new(
        SOURCE_POWERCFG,
        "MeasuredRuntimeHours",
        format!("{hours:.2}"),
    ))
    .how_to_verify(
        "Di file XML `powercfg /batteryreport`, buka blok <EnergyDrains>. Tiap <Drain> \
         punya StartChargeCapacity, EndChargeCapacity, dan timestamp. Selisih kapasitas \
         dibagi selisih waktu = daya nyata. Lalu bandingkan sendiri: apakah baterai \
         benar-benar bertahan selama yang diklaim kapasitasnya? Uji 30 menit memutar \
         video pada brightness 50% adalah cara paling langsung.",
    )
    .false_positive(
        "Beban berat (render, game, kompilasi) memang membuat runtime pendek tanpa \
         baterai rusak. Karena itu temuan ini mensyaratkan daya di bawah 20 W — kalau \
         riwayat Anda penuh sesi berat, angkanya tidak mewakili pemakaian ringan.",
    )
    .escalate_if(&["BAT-003"])
    .build()
    .ok()
}

/// Hitung selisih detik antara dua timestamp `YYYY-MM-DDTHH:MM:SS`.
///
/// Sengaja hanya butuh presisi detik dan tidak peduli zona waktu: kedua nilai
/// berasal dari field yang sama (`Timestamp` vs `Timestamp`, atau `Local*` vs
/// `Local*`), sehingga offset-nya saling menghapus.
fn seconds_between(a: &str, b: &str) -> Option<u64> {
    let ta = parse_timestamp(a)?;
    let tb = parse_timestamp(b)?;
    tb.checked_sub(ta)
}

/// Detik sejak epoch dari `YYYY-MM-DDTHH:MM:SS` (abaikan sufiks zona).
fn parse_timestamp(s: &str) -> Option<u64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: i64 = dp.next()?.parse().ok()?;
    let d: i64 = dp.next()?.parse().ok()?;
    let time = time.trim_end_matches('Z');
    let mut tp = time.split(':');
    let h: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.split('.').next()?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    let total = days * 86_400 + h * 3600 + mi * 60 + sec;
    u64::try_from(total).ok()
}

/// Hari sejak 1970-01-01 (algoritma Howard Hinnant, hari kabisat dihitung).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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
