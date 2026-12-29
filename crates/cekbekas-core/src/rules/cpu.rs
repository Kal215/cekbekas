//! Aturan prosesor: `CPU-001` (lihat `docs/FINDINGS.md` §12).
//!
//! # Kenapa ini ada
//!
//! Di laptop modern CPU **disolder** ke mainboard. Nama CPU yang tidak ada di
//! konfigurasi pabrik seri unit adalah sinyal bahwa board-nya sudah diganti
//! (atau unit-nya bukan seri yang diklaim) — bukan sinyal "CPU lambat".
//!
//! # Kenapa tabelnya kecil dan bertanggal
//!
//! Sama seperti `STO-004`: tabel dikurasi dari halaman spesifikasi resmi dan
//! setiap entri mencantumkan URL sumber serta tanggal kurasi. Seri yang tidak
//! ada di tabel tidak menghasilkan temuan — menuduh tanpa pembanding adalah
//! menebak.
//!
//! # Yang tidak diklaim
//!
//! Kecepatan, suhu, dan throttling tidak diperiksa di sini (butuh stress test).
//! Yang dibandingkan hanya nama model CPU terhadap daftar opsi yang dijual
//! pabrik untuk seri itu.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::sources::cpu::CpuInfo;

/// Sumber nama bukti: prosesor dari WMI.
pub const SOURCE_WMI: &str = "wmi-processor";

/// Konfigurasi CPU pabrik untuk satu seri.
pub struct CpuProfile {
    /// Pola nama seri, kapital; dicocokkan sebagai sub-string.
    pub series_patterns: &'static [&'static str],
    /// Opsi CPU yang dijual pabrik (potongan nama yang khas, mis. `i3-1115G4`).
    pub cpus: &'static [&'static str],
    /// Sumber kurasi — dicetak di bukti supaya bisa diperiksa ulang.
    pub source_url: &'static str,
    /// Tanggal kurasi, `YYYY-MM-DD`.
    pub curated_on: &'static str,
}

/// Tabel konfigurasi CPU pabrik.
///
/// Hanya berisi seri yang benar-benar sudah dibaca halaman spesifikasi resminya.
pub const CPU_TABLE: &[CpuProfile] = &[CpuProfile {
    // Halaman resmi global menyebut dua opsi prosesor:
    //   "11th Generation Intel Core i3-1115G4 (up to 4.1 GHz, 2 Cores, 4 Threads, 6 MB Cache)"
    //   "11th Generation Intel Core i5-11300H (up to 4.4 GHz, 4 Cores, 8 Threads, 8 MB Cache)"
    series_patterns: &["TM2039", "REDMIBOOK 15"],
    cpus: &["i3-1115G4", "i5-11300H"],
    source_url: "https://www.mi.com/global/product/redmibook-15/specs/",
    curated_on: "2026-12-29",
}];

/// Cari profil CPU untuk sebuah seri.
#[must_use]
pub fn profile_for(series: &str) -> Option<&'static CpuProfile> {
    let upper = series.to_uppercase();
    CPU_TABLE.iter().find(|p| {
        p.series_patterns
            .iter()
            .any(|pat| upper.contains(&pat.to_uppercase()))
    })
}

/// Apakah nama CPU cocok dengan salah satu opsi pabrik.
///
/// Pencocokan case-insensitive dan hanya butuh potongan nama yang khas
/// (`i3-1115G4`), karena `Win32_Processor.Name` memuat awalan pemasaran yang
/// berbeda-beda antar Windows ("11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz").
#[must_use]
pub fn matches_any(name: &str, options: &[&str]) -> bool {
    let lower = name.to_lowercase();
    options
        .iter()
        .any(|opt| lower.contains(&opt.to_lowercase()))
}

/// Jalankan aturan CPU.
#[must_use]
pub fn evaluate(cpu: &CpuInfo, series: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_cpu_against_factory(cpu, series));
    out
}

/// `CPU-001` — nama CPU tidak ada di konfigurasi pabrik seri ini.
fn check_cpu_against_factory(cpu: &CpuInfo, series: &str) -> Option<Finding> {
    if !cpu.has_name() {
        return None;
    }
    let profile = profile_for(series)?;
    if matches_any(&cpu.name, profile.cpus) {
        return None;
    }

    let options = profile.cpus.join(" / ");
    let claim = format!(
        "Prosesor yang terbaca adalah \"{}\" — tidak ada di daftar konfigurasi pabrik \
         untuk seri ini ({}). Di laptop modern CPU disolder ke mainboard, jadi ini \
         lebih menunjuk ke board yang diganti atau unit yang bukan seri ini daripada \
         ke CPU yang ditukar.",
        cpu.name.trim(),
        options
    );

    Finding::builder("CPU-001", ModuleId::Cpu, Severity::Notice, claim)
        .confidence(Confidence::Low)
        .evidence(Evidence::new(SOURCE_WMI, "Name", cpu.name.trim()))
        .evidence(Evidence::new(SOURCE_WMI, "series", series.trim()))
        .evidence(Evidence::new(
            "kurasi-pabrik",
            "cpu_options",
            options.clone(),
        ))
        .evidence(Evidence::new("kurasi-pabrik", "source", profile.source_url))
        .evidence(Evidence::new(
            "kurasi-pabrik",
            "curated_on",
            profile.curated_on,
        ))
        .how_to_verify(
            "Jalankan `wmic cpu get name` atau buka Settings → System → About → \
             Device specifications. Lalu buka halaman spesifikasi resmi seri tersebut \
             dan bandingkan bagian Processor. Atau cocokkan dengan stiker/label board \
             di dalam penutup bawah laptop.",
        )
        .false_positive(
            "Varian regional kadang tidak terdokumentasi di halaman resmi, dan tabel \
             ini hanya berisi seri yang sudah dikurasi. Nama CPU juga bisa berbeda \
             antar versi AGESA/Windows tanpa CPU-nya berubah. Karena itu temuan ini \
             berstatus Notice dengan keyakinan Low, bukan tuduhan.",
        )
        .build()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cpu(name: &str) -> CpuInfo {
        let m: HashMap<String, String> = [("cpu.name".to_string(), name.to_string())]
            .into_iter()
            .collect();
        crate::sources::cpu::from_probe(&m)
    }

    #[test]
    fn listed_cpu_is_not_flagged() {
        let f = evaluate(
            &cpu("11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz"),
            "TM2039",
        );
        assert!(f.is_empty(), "CPU yang ada di spek tidak boleh ditandai");
    }

    #[test]
    fn other_listed_cpu_is_not_flagged() {
        let f = evaluate(
            &cpu("11th Gen Intel(R) Core(TM) i5-11300H @ 3.10GHz"),
            "TM2039",
        );
        assert_eq!(f.len(), 0);
    }

    #[test]
    fn unlisted_cpu_is_flagged() {
        let f = evaluate(&cpu("AMD Ryzen 5 5500U with Radeon Graphics"), "TM2039");
        let x = f
            .iter()
            .find(|f| f.id() == "CPU-001")
            .expect("CPU-001 harus muncul");
        assert_eq!(x.severity(), Severity::Notice);
        assert!(x.claim().contains("Ryzen"));
    }

    #[test]
    fn unknown_series_produces_nothing() {
        let f = evaluate(&cpu("Intel(R) Core(TM) i7-8565U"), "TM9999");
        assert!(f.is_empty(), "seri tak dikenal: diam, bukan menebak");
    }

    #[test]
    fn empty_name_produces_nothing() {
        let f = evaluate(&cpu(""), "TM2039");
        assert_eq!(f.len(), 0);
    }

    #[test]
    fn case_insensitive_match() {
        assert!(matches_any("intel CORE i3-1115g4 @ 3ghz", &["i3-1115G4"]));
        assert!(!matches_any("intel CORE i7-1165G7", &["i3-1115G4"]));
    }

    #[test]
    fn every_finding_satisfies_model_invariants() {
        let f = evaluate(&cpu("Intel(R) Xeon(R) W-10855M"), "TM2039");
        assert_ne!(f.len(), 0);
        for x in &f {
            assert!(!x.evidence().is_empty(), "{} tanpa bukti", x.id());
            assert!(!x.how_to_verify().is_empty(), "{} tanpa verifikasi", x.id());
            assert!(
                !x.false_positive().is_empty(),
                "{} tanpa batas salah tuduh",
                x.id()
            );
        }
    }
}
