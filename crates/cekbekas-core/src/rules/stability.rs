//! Aturan keandalan sistem dari Event Log Windows: `STB-001..005`
//! (lihat `docs/FINDINGS.md` §10).
//!
//! # Sumber yang bisa dibaca tanpa admin
//!
//! Log `System` terbaca oleh pengguna biasa. Di dalamnya ada jejak yang tidak
//! muncul di WMI: unit mati mendadak (`Kernel-Power` 41 / `EventLog` 6008),
//! error hardware (`WHEA-Logger` 17/18/19), error disk (provider `disk`
//! 7/51/153), dan — yang paling penting — **jejak kalau log-nya pernah
//! dihapus** (`EventLog` 104).
//!
//! # Kenapa log yang dihapus dibicarakan, bukan dilewati
//!
//! Menghapus log adalah cara termudah menyembunyikan riwayat crash. Tapi
//! penghapusan itu sendiri tercatat. Yang tidak boleh disimpulkan: "log hilang
//! = penipuan" — instal ulang Windows juga mengosongkan log, dan itu wajar.
//! Karena itu `STB-004`/`STB-005` membandingkan tanggal log dengan tanggal
//! instal OS dan menyebut ambangnya.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::rules::identity::Date;
use crate::sources::eventlog::StabilityInfo;

/// Sumber bukti: log `System` Windows.
pub const SOURCE_EVENTLOG: &str = "win-eventlog";

/// Selisih bulan (log tertua vs instal OS) yang masih dianggap wajar.
///
/// Log `System` punya ukuran maksimum dan berputar saat penuh — pada unit yang
/// lama dipakai, kejadian paling tua memang bisa hilang. Satu bulan memberi
/// ruang untuk perputaran itu tanpa menelan sinyal "log baru saja di-reset".
const COVERAGE_GAP_MONTHS: i32 = 1;

/// Jalankan semua aturan keandalan.
///
/// `os_install_date` dipakai untuk membedakan log yang dihapus sengaja dari
/// log yang kosong karena instal ulang.
#[must_use]
pub fn evaluate(info: &StabilityInfo, os_install_date: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_unexpected_shutdowns(info));
    out.extend(check_hardware_errors(info));
    out.extend(check_disk_errors(info));
    out.extend(check_log_cleared(info, os_install_date));
    out.extend(check_coverage_gap(info, os_install_date));
    out
}

/// `STB-001` — unit pernah mati mendadak.
fn check_unexpected_shutdowns(info: &StabilityInfo) -> Option<Finding> {
    let n = info.unexpected_shutdowns();
    if n == 0 {
        return None;
    }
    // Makin sering, makin berat. Satu-dua kali bisa baterai habis; belasan kali
    // adalah pola.
    let severity = if n >= 5 {
        Severity::Warn
    } else {
        Severity::Notice
    };
    let latest = info
        .latest_kernel_power_41
        .as_deref()
        .unwrap_or("tidak terbaca");
    let claim = format!(
        "Windows mencatat {n} kali unit mati tanpa shutdown bersih (terakhir {latest}). \
         Jumlah sebanyak ini bukan sekadar baterai habis sekali dua kali — layak \
         ditanyakan ke penjual, atau diperiksa apakah ada komponen yang membuat \
         unit restart sendiri."
    );

    let mut b = Finding::builder("STB-001", ModuleId::Stability, severity, claim)
        .confidence(Confidence::Medium)
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "Kernel-Power.41",
            info.kernel_power_41.to_string(),
        ))
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "EventLog.6008",
            info.eventlog_6008.to_string(),
        ));
    if let Some(d) = &info.latest_kernel_power_41 {
        b = b.evidence(Evidence::new(SOURCE_EVENTLOG, "Kernel-Power.41.latest", d));
    }
    b.how_to_verify(
        "Buka Event Viewer → Windows Logs → System → Filter Current Log → isi Event IDs \
         `41,6008` (atau PowerShell: `Get-WinEvent -FilterHashtable @{LogName='System';\
         Id=41,6008}`). Cocokkan jumlah dan tanggalnya dengan yang tertulis di sini.",
    )
    .false_positive(
        "Baterai yang habis sampai mati total, charger/kabel longgar, atau reset paksa \
         (tombol power ditahan) juga tercatat sebagai mati mendadak. BSOD karena driver \
         juga menghasilkan 41. Ini bukan bukti kerusakan hardware dengan sendirinya — \
         yang penting adalah apakah jumlahnya terus bertambah.",
    )
    .build()
    .ok()
}

/// `STB-002` — error hardware tercatat di log.
fn check_hardware_errors(info: &StabilityInfo) -> Option<Finding> {
    if info.hardware_errors == 0 {
        return None;
    }
    let latest = info
        .latest_hardware_error
        .as_deref()
        .unwrap_or("tidak terbaca");
    let claim = format!(
        "Log sistem mencatat {} kejadian error hardware (WHEA-Logger 17/18/19, terakhir \
         {latest}). WHEA adalah lapisan Windows yang menangkap error yang dilaporkan \
         prosesor, memori, atau PCIe — kejadian berulang biasanya berarti ada komponen \
         atau firmware yang tidak stabil.",
        info.hardware_errors
    );

    let mut b = Finding::builder("STB-002", ModuleId::Stability, Severity::Warn, claim)
        .confidence(Confidence::Medium)
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "WHEA-Logger.17-19",
            info.hardware_errors.to_string(),
        ));
    if let Some(d) = &info.latest_hardware_error {
        b = b.evidence(Evidence::new(SOURCE_EVENTLOG, "WHEA-Logger.latest", d));
    }
    b.how_to_verify(
        "Event Viewer → System → Filter Current Log → Source `Microsoft-Windows-WHEA-Logger`. \
         Atau: `Get-WinEvent -FilterHashtable @{LogName='System'; \
         ProviderName='Microsoft-Windows-WHEA-Logger'}`. Lihat juga apakah kejadiannya \
         berulang di hari yang sama.",
    )
    .false_positive(
        "WHEA juga mencatat error yang **dikoreksi** — error single-bit dari driver atau \
         firmware yang belum stabil sering hilang setelah update BIOS/Windows. Unit yang \
         di-overclock/undervolt bisa memunculkannya tanpa kerusakan. Yang lebih berarti: \
         error yang berulang dengan komponen yang sama.",
    )
    .build()
    .ok()
}

/// `STB-003` — error baca/tulis disk tercatat di log.
fn check_disk_errors(info: &StabilityInfo) -> Option<Finding> {
    if info.disk_errors == 0 {
        return None;
    }
    let latest = info.latest_disk_error.as_deref().unwrap_or("tidak terbaca");
    let claim = format!(
        "Log sistem mencatat {} kejadian error disk (provider `disk` id 7/51/153, terakhir \
         {latest}). Ini bisa berarti sektor yang gagal dibaca atau koneksi drive yang \
         putus-putus — untuk laptop bekas, keduanya perlu ditanyakan sebelum membeli.",
        info.disk_errors
    );

    let mut b = Finding::builder("STB-003", ModuleId::Stability, Severity::Warn, claim)
        .confidence(Confidence::Medium)
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "disk.7-51-153",
            info.disk_errors.to_string(),
        ));
    if let Some(d) = &info.latest_disk_error {
        b = b.evidence(Evidence::new(SOURCE_EVENTLOG, "disk.latest", d));
    }
    b.how_to_verify(
        "Event Viewer → System → Filter Current Log → Source `disk`, Event IDs `7,51,153`. \
         Atau: `Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='disk'; \
         Id=7,51,153}`.",
    )
    .false_positive(
        "Kabel SATA yang kurang duduk atau mode AHCI yang berubah bisa menghasilkan error \
         yang sama. Satu-dua kejadian lama tidak berarti disk akan mati; yang penting \
         apakah error-nya baru atau berulang.",
    )
    .build()
    .ok()
}

/// `STB-004` — log sistem pernah dihapus.
fn check_log_cleared(info: &StabilityInfo, os_install_date: Option<&str>) -> Option<Finding> {
    if info.log_cleared == 0 {
        return None;
    }
    let cleared = info.latest_log_cleared.as_deref();
    // Log yang dihapus SETELAH OS terpasang tidak bisa dijelaskan oleh instal
    // ulang — itu sinyal yang lebih kuat. Kalau tanggalnya sama/lebih tua,
    // anggap itu bagian dari instalasi.
    let cleared_date = cleared.and_then(Date::parse);
    let install = os_install_date.and_then(Date::parse);
    let after_install = match (cleared_date, install) {
        (Some(c), Some(i)) => c > i,
        _ => false,
    };
    let (severity, confidence) = if after_install {
        (Severity::Warn, Confidence::Medium)
    } else {
        (Severity::Notice, Confidence::Low)
    };

    let claimed = cleared.unwrap_or("tidak terbaca");
    let claim = if after_install {
        format!(
            "Log sistem dihapus pada {claimed} — setelah Windows terpasang. Riwayat \
             kejadian sebelum tanggal itu tidak bisa diperiksa, dan penghapusan setelah \
             pemakaian (bukan saat instalasi) adalah hal yang layak ditanyakan."
        )
    } else {
        format!(
            "Log sistem pernah dihapus (EventLog 104, terakhir {claimed}). Kalau tanggalnya \
             berdekatan dengan tanggal instal Windows, ini wajar — instal ulang memang \
             mengosongkan log. Yang tidak bisa diperiksa: kejadian sebelum tanggal itu."
        )
    };

    Finding::builder("STB-004", ModuleId::Stability, severity, claim)
        .confidence(confidence)
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "EventLog.104",
            info.log_cleared.to_string(),
        ))
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "EventLog.104.latest",
            claimed,
        ))
        .how_to_verify(
            "Event Viewer → System → Filter Current Log → Event ID `104` (sumber EventLog). \
             Atau: `Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='EventLog'; \
             Id=104}`. Bandingkan tanggalnya dengan `systeminfo` → Original Install Date.",
        )
        .false_positive(
            "Windows Reset, instal ulang, atau alat pembersih log menghapus log Sistem — \
             semuanya sah dan tidak menandakan penipuan. Yang lebih berarti adalah selisih \
             antara tanggal log dihapus dan tanggal instal.",
        )
        .build()
        .ok()
}

/// `STB-005` — log sistem tidak mencakup sejak Windows terpasang.
fn check_coverage_gap(info: &StabilityInfo, os_install_date: Option<&str>) -> Option<Finding> {
    let oldest = Date::parse(info.oldest_event.as_deref()?)?;
    let install = Date::parse(os_install_date?)?;
    let gap = install.months_until(oldest);
    if gap <= COVERAGE_GAP_MONTHS {
        return None;
    }

    let claim = format!(
        "Kejadian tertua di log sistem adalah {} — {gap} bulan setelah Windows \
         terpasang ({}). Artinya riwayat sebelum tanggal itu tidak ada, entah \
         karena log pernah dihapus atau karena log penuh lalu berputar. Kejadian crash \
         sebelum {} tidak bisa diperiksa dari mesin ini.",
        oldest.to_iso(),
        install.to_iso(),
        oldest.to_iso()
    );

    Finding::builder("STB-005", ModuleId::Stability, Severity::Notice, claim)
        .confidence(Confidence::Low)
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "System.oldest",
            oldest.to_iso(),
        ))
        .evidence(Evidence::new(
            SOURCE_EVENTLOG,
            "OS.InstallDate",
            install.to_iso(),
        ))
        .how_to_verify(
            "Event Viewer → System → klik paling bawah daftar (atau `Get-WinEvent -LogName \
             System -Oldest -MaxEvents 1`). Bandingkan tanggalnya dengan `systeminfo` → \
             Original Install Date.",
        )
        .false_positive(
            "Log Sistem punya ukuran maksimum dan berputar saat penuh — laptop yang dipakai \
             bertahun-tahun memang bisa kehilangan kejadian paling lama. Kehadiran \
             `STB-004` (log pernah dihapus) membuat dugaan ini lebih kuat, tapi bukan bukti.",
        )
        .build()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(pairs: &[(&str, &str)]) -> StabilityInfo {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        crate::sources::eventlog::from_probe(&m)
    }

    #[test]
    fn clean_log_produces_no_findings() {
        let i = info(&[("stb.oldest", "2026-08-30"), ("stb.record_count", "5132")]);
        let f = evaluate(&i, Some("2026-08-30"));
        assert!(
            f.is_empty(),
            "log bersih tidak boleh menghasilkan temuan: {:?}",
            f.iter().map(Finding::id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn unexpected_shutdowns_reported_and_escalate_with_count() {
        let few = evaluate(
            &info(&[
                ("stb.kp41", "2"),
                ("stb.ev6008", "2"),
                ("stb.oldest", "2026-08-30"),
            ]),
            Some("2026-08-30"),
        );
        let f = few
            .iter()
            .find(|f| f.id() == "STB-001")
            .expect("STB-001 harus ada");
        assert_eq!(f.severity(), Severity::Notice, "2 kali masih notice");

        let many = evaluate(
            &info(&[
                ("stb.kp41", "9"),
                ("stb.ev6008", "9"),
                ("stb.oldest", "2026-08-30"),
            ]),
            Some("2026-08-30"),
        );
        let f = many
            .iter()
            .find(|f| f.id() == "STB-001")
            .expect("STB-001 harus ada");
        assert_eq!(f.severity(), Severity::Warn, "9 kali harus warn");
    }

    #[test]
    fn hardware_and_disk_errors_are_reported() {
        let f = evaluate(
            &info(&[
                ("stb.oldest", "2026-08-30"),
                ("stb.whea", "3"),
                ("stb.diskerr", "2"),
            ]),
            Some("2026-08-30"),
        );
        let ids: Vec<&str> = f.iter().map(Finding::id).collect();
        assert!(ids.contains(&"STB-002"));
        assert!(ids.contains(&"STB-003"));
    }

    #[test]
    fn log_cleared_after_install_is_warn_notice_otherwis() {
        let after = evaluate(
            &info(&[
                ("stb.oldest", "2026-08-30"),
                ("stb.log_cleared", "1"),
                ("stb.log_cleared_latest", "2026-11-01"),
            ]),
            Some("2026-08-30"),
        );
        let f = after.iter().find(|f| f.id() == "STB-004").expect("STB-004");
        assert_eq!(f.severity(), Severity::Warn);

        let same_day = evaluate(
            &info(&[
                ("stb.oldest", "2026-08-30"),
                ("stb.log_cleared", "1"),
                ("stb.log_cleared_latest", "2026-08-30"),
            ]),
            Some("2026-08-30"),
        );
        let f = same_day
            .iter()
            .find(|f| f.id() == "STB-004")
            .expect("STB-004");
        assert_eq!(f.severity(), Severity::Notice);
    }

    #[test]
    fn coverage_gap_reported_but_not_for_normal_rotation() {
        let gap = evaluate(&info(&[("stb.oldest", "2026-11-01")]), Some("2026-08-30"));
        assert!(gap.iter().any(|f| f.id() == "STB-005"));

        let ok = evaluate(&info(&[("stb.oldest", "2026-08-15")]), Some("2026-08-30"));
        assert!(!ok.iter().any(|f| f.id() == "STB-005"));
    }

    /// Setiap temuan wajib memenuhi invarian model: ada bukti, cara verifikasi,
    /// dan batas salah tuduh. Kalau satu aturan lupa mengisinya, test ini gagal.
    #[test]
    fn every_finding_satisfies_model_invariants() {
        let f = evaluate(
            &info(&[
                ("stb.oldest", "2026-01-01"),
                ("stb.kp41", "9"),
                ("stb.whea", "3"),
                ("stb.diskerr", "2"),
                ("stb.log_cleared", "1"),
                ("stb.log_cleared_latest", "2026-11-01"),
            ]),
            Some("2025-01-01"),
        );
        assert_ne!(f.len(), 0, "kondisi uji harus menghasilkan temuan");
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
