//! Aturan layar/panel: `DSP-001..002` (lihat `docs/FINDINGS.md` §11).
//!
//! Keduanya memakai data yang terbaca **tanpa admin**:
//! - EDID panel lewat `WmiMonitorID` (pabrikan, kode produk, tahun + minggu
//!   produksi);
//! - nama adapter grafis dari `Win32_VideoController`.
//!
//! # Kenapa "panel lebih baru dari BIOS" adalah sinyal yang layak dicatat
//!
//! Panel diproduksi **sebelum** laptop dirakit, jadi tanggal panel wajar lebih
//! tua dari tanggal BIOS. Panel yang dibuat beberapa bulan setelah BIOS unit
//! dirilis hampir pasti dipasang belakangan — layar pernah diganti. Itu
//! perbaikan yang sah, bukan tuduhan; laporannya hanya menyebut fakta tanggal.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::rules::identity::Date;
use crate::sources::edid::{DisplayInfo, Monitor};

/// Sumber bukti: EDID panel dari WMI.
pub const SOURCE_EDID: &str = "wmi-monitor-edid";
/// Sumber bukti: tanggal BIOS dari SMBIOS.
pub const SOURCE_BIOS: &str = "smbios-bios-date";
/// Sumber bukti: daftar adapter grafis dari WMI.
pub const SOURCE_VIDEO: &str = "wmi-videocontroller";

/// Selisih bulan (panel vs BIOS) yang dianggap normal.
///
/// Panel dibuat sebelum perakitan, jadi selisih negatif (panel lebih tua)
/// normal. Toleransi nol bulan untuk panel yang lebih **baru**: BIOS unit ini
/// terbit saat perakitan, panel yang dibuat setelahnya tidak mungkin ikut
/// terpasang dari pabrik untuk unit yang sama.
const PANEL_NEWER_TOLERANCE_MONTHS: i32 = 0;

/// Nama adapter grafis bawaan Windows saat driver belum terpasang.
const BASIC_DISPLAY_MARKERS: &[&str] = &[
    "microsoft basic display adapter",
    "microsoft basic render driver",
];

/// Jalankan semua aturan display.
#[must_use]
pub fn evaluate(info: &DisplayInfo, bios_date: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_panel_after_bios(info, bios_date));
    out.extend(check_basic_display_driver(info));
    out
}

/// `DSP-001` — panel dibuat setelah BIOS unit ini dirilis.
fn check_panel_after_bios(info: &DisplayInfo, bios_date: Option<&str>) -> Option<Finding> {
    let bios = Date::parse(bios_date?)?;
    for m in &info.monitors {
        let Some((year, month)) = m.approx_month() else {
            continue;
        };
        let panel = Date {
            year,
            month,
            day: 1,
        };
        let ahead = bios.months_until(panel);
        if ahead <= PANEL_NEWER_TOLERANCE_MONTHS {
            continue;
        }
        return build_panel_finding(m, bios, panel, ahead);
    }
    None
}

fn build_panel_finding(m: &Monitor, bios: Date, panel: Date, ahead: i32) -> Option<Finding> {
    let claim = format!(
        "Panel layar terpasang diproduksi sekitar {panel} (EDID: {}, tahun {} minggu {}), \
         {ahead} bulan setelah BIOS unit ini dirilis ({bios}). Panel dibuat sebelum laptop \
         dirakit, jadi panel yang lebih baru dari BIOS hampir pasti pengganti — layar \
         pernah diganti atau diperbaiki.",
        m.label(),
        m.year.unwrap_or(0),
        m.week.unwrap_or(0),
        bios = bios.to_iso(),
        panel = panel.to_iso(),
    );

    Finding::builder("DSP-001", ModuleId::Display, Severity::Notice, claim)
        .confidence(Confidence::Medium)
        .evidence(Evidence::new(
            SOURCE_EDID,
            "YearOfManufacture",
            m.year.unwrap_or(0).to_string(),
        ))
        .evidence(Evidence::new(
            SOURCE_EDID,
            "WeekOfManufacture",
            m.week.unwrap_or(0).to_string(),
        ))
        .evidence(Evidence::new(SOURCE_EDID, "Monitor", m.label()))
        .evidence(Evidence::new(SOURCE_BIOS, "BiosReleaseDate", bios.to_iso()))
        .how_to_verify(
            "Baca EDID panel: `Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID` \
             (lihat YearOfManufacture dan WeekOfManufacture), lalu bandingkan dengan \
             `wmic bios get releasedate`. Aplikasi seperti HWiNFO/Crucial juga menampilkan \
             tanggal produksi panel. Alternatif paling langsung: buka penutup layar dan \
             baca label di kabel fleksibel panel.",
        )
        .false_positive(
            "BIOS yang di-update belakangan punya tanggal lebih baru dari panel, jadi \
             selisih positif tidak selalu berarti panel diganti — yang lebih meyakinkan \
             adalah panel yang lebih baru dari tanggal BIOS asli unit. Layar pecah lalu \
             diganti adalah perbaikan yang sah, bukan penipuan. Beberapa panel juga \
             mengisi tahun produksinya asal-asalan atau tidak mengisinya sama sekali.",
        )
        .build()
        .ok()
}

/// `DSP-002` — driver grafis belum terpasang (adapter bawaan Windows).
fn check_basic_display_driver(info: &DisplayInfo) -> Option<Finding> {
    let gpu = info.gpu.as_deref()?;
    let lower = gpu.to_ascii_lowercase();
    if !BASIC_DISPLAY_MARKERS.iter().any(|m| lower.contains(m)) {
        return None;
    }

    Finding::builder(
        "DSP-002",
        ModuleId::Display,
        Severity::Notice,
        format!(
            "Adapter grafis yang aktif adalah \"{gpu}\" — driver grafis belum terpasang. \
             Ini ciri khas Windows yang baru diinstal ulang tanpa memasang driver vendor. \
             Layar tetap tampil, tapi akselerasi hardware, kecerahan, dan penghemat daya \
             belum berjalan penuh."
        ),
    )
    .confidence(Confidence::Low)
    .evidence(Evidence::new(SOURCE_VIDEO, "Name", gpu))
    .how_to_verify(
        "Jalankan `Get-CimInstance Win32_VideoController | Select-Object Name` atau buka \
         Device Manager → Display adapters. Kalau yang tertulis 'Microsoft Basic Display \
         Adapter', driver grafis memang belum terpasang.",
    )
    .false_positive(
        "Tidak ada driver grafis bisa berarti unit baru saja diinstal ulang (wajar untuk \
         laptop bekas yang disiapkan penjual), atau driver yang bentrok setelah update. \
         Ini bukan kerusakan hardware — installer driver dari situs pabrikan menyelesaikannya.",
    )
    .build()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::edid;

    fn display(pairs: &[(&str, &str)]) -> DisplayInfo {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        edid::from_probe(&m)
    }

    fn real_panel() -> DisplayInfo {
        display(&[
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.product", "09EF"),
            ("dsp.0.serial", "0"),
            ("dsp.0.year", "2020"),
            ("dsp.0.week", "53"),
            ("gpu.name", "Intel(R) UHD Graphics"),
        ])
    }

    #[test]
    fn original_panel_is_not_flagged() {
        // Panel 2020-W53, BIOS 2021-05-21: panel lebih tua, normal.
        let f = evaluate(&real_panel(), Some("2021-05-21"));
        assert!(
            f.is_empty(),
            "panel asli tidak boleh dianggap pengganti: {:?}",
            f.iter().map(Finding::id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn panel_newer_than_bios_is_flagged() {
        let newer = display(&[
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.product", "09EF"),
            ("dsp.0.year", "2022"),
            ("dsp.0.week", "10"),
            ("gpu.name", "Intel(R) UHD Graphics"),
        ]);
        let f = evaluate(&newer, Some("2021-05-21"));
        let x = f
            .iter()
            .find(|f| f.id() == "DSP-001")
            .expect("DSP-001 harus muncul");
        assert_eq!(x.severity(), Severity::Notice);
        assert!(x.claim().contains("2022"));
    }

    #[test]
    fn panel_without_edid_date_is_not_judged() {
        let no_date = display(&[("dsp.0.mfr", "BOE"), ("dsp.0.product", "09EF")]);
        let f = evaluate(&no_date, Some("2021-05-21"));
        assert!(f.is_empty(), "tanpa tanggal, jangan menuduh apa pun");
    }

    #[test]
    fn basic_display_driver_is_flagged() {
        let d = display(&[
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.year", "2020"),
            ("dsp.0.week", "50"),
            ("gpu.name", "Microsoft Basic Display Adapter"),
        ]);
        let f = evaluate(&d, Some("2021-05-21"));
        assert!(f.iter().any(|f| f.id() == "DSP-002"));
    }

    #[test]
    fn normal_gpu_does_not_trigger_basic_driver() {
        let d = display(&[
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.year", "2020"),
            ("dsp.0.week", "50"),
            ("gpu.name", "Intel(R) Iris(R) Xe Graphics"),
        ]);
        let f = evaluate(&d, Some("2021-05-21"));
        assert!(!f.iter().any(|f| f.id() == "DSP-002"));
    }

    #[test]
    fn every_finding_satisfies_model_invariants() {
        let d = display(&[
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.product", "09EF"),
            ("dsp.0.year", "2023"),
            ("dsp.0.week", "20"),
            ("gpu.name", "Microsoft Basic Display Adapter"),
        ]);
        let f = evaluate(&d, Some("2021-05-21"));
        assert!(f.len() >= 2);
        for x in &f {
            assert!(!x.evidence().is_empty(), "{} tanpa bukti", x.id());
            assert!(
                !x.how_to_verify().is_empty(),
                "{} tanpa cara verifikasi",
                x.id()
            );
            assert!(
                !x.false_positive().is_empty(),
                "{} tanpa batas salah tuduh",
                x.id()
            );
        }
    }
}
