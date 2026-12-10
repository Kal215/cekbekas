//! Laporan: JSON + digest yang bisa diverifikasi ulang.
//!
//! Aturan yang dipegang (lihat `docs/PLAN.md` §6):
//!
//! - `digest` = SHA-256 dari isi laporan **tanpa** `generated_at` dan tanpa
//!   `digest` itu sendiri, sehingga dua run di mesin yang sama menghasilkan
//!   digest identik. Ini yang membuat klaim "laporan ini bukan hasil editan"
//!   bisa dites.
//! - Serial, OEM key, dan UUID tidak pernah ikut kecuali diminta eksplisit,
//!   dan laporan lalu ditandai `sensitive: true`.
//! - Daftar batas (`LIMITS.md`) wajib ada di setiap laporan.

use cekbekas_core::{Finding, ModuleId, ModuleStatus, Severity, Tally};
use std::fmt::Write as _;

use crate::sha256::sha256;

/// Batas yang selalu ikut dilaporkan, disalin dari `docs/LIMITS.md`.
pub const LIMITS_SUMMARY: &[&str] = &[
    "Tidak memeriksa dead pixel, retak bodi, atau engsel longgar",
    "Tidak memeriksa baterai drop di bawah beban",
    "Tidak memeriksa thermal throttling",
    "Tidak memeriksa kualitas panel, speaker, kamera, atau kondisi port fisik",
    "Tidak memeriksa riwayat servis, status blacklist, atau kelengkapan unit",
];

/// Ringkasan satu modul untuk laporan.
#[derive(Debug, Clone)]
pub struct ModuleSection {
    pub module: ModuleId,
    pub status: String,
    pub status_detail: Option<String>,
    pub findings: Vec<Finding>,
}

impl ModuleSection {
    #[must_use]
    pub fn from_report(report: &cekbekas_core::ModuleReport) -> Self {
        let (status, detail) = match &report.status {
            ModuleStatus::Ok => ("ok".to_string(), None),
            ModuleStatus::Partial { missing } => (
                "partial".to_string(),
                Some(format!("tidak terbaca: {}", missing.join(", "))),
            ),
            ModuleStatus::NeedsAdmin { reason } => {
                ("needs-admin".to_string(), Some(reason.clone()))
            }
            ModuleStatus::Unavailable { reason } => {
                ("unavailable".to_string(), Some(reason.clone()))
            }
        };
        Self {
            module: report.module,
            status,
            status_detail: detail,
            findings: report.findings.clone(),
        }
    }
}

/// Mesin yang diperiksa. Semua field opsional karena tidak semua bisa dibaca
/// tanpa privilege.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub manufacturer: String,
    pub model: String,
    pub bios_version: String,
    pub bios_date: String,
    pub os_caption: String,
    pub os_build: String,
    pub os_install_date: String,
}

/// Laporan lengkap.
#[derive(Debug, Clone)]
pub struct Report {
    pub generated_at: String,
    pub machine: Machine,
    pub modules: Vec<ModuleSection>,
    pub sensitive: bool,
    pub digest: String,
}

impl Report {
    /// Bangun laporan lalu hitung digest-nya.
    #[must_use]
    pub fn new(
        generated_at: impl Into<String>,
        machine: Machine,
        modules: Vec<ModuleSection>,
    ) -> Self {
        let mut r = Self {
            generated_at: generated_at.into(),
            machine,
            modules,
            sensitive: false,
            digest: String::new(),
        };
        r.digest = r.compute_text_digest();
        r
    }

    /// Semua finding, lintas modul.
    #[must_use]
    pub fn findings(&self) -> Vec<&Finding> {
        self.modules
            .iter()
            .flat_map(|m| m.findings.iter())
            .collect()
    }

    /// Hitungan per tingkat keparahan.
    #[must_use]
    pub fn tally(&self) -> Tally {
        Tally::of(self.findings())
    }

    /// Isi kanonik untuk hashing: deterministik, tanpa field yang berubah antar-run.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "cekbekas/report/v1");
        let _ = writeln!(
            s,
            "machine\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.machine.manufacturer,
            self.machine.model,
            self.machine.bios_version,
            self.machine.bios_date,
            self.machine.os_build,
            self.machine.os_install_date,
            self.sensitive
        );
        for m in &self.modules {
            let _ = writeln!(s, "module\t{}\t{}", m.module, m.status);
            if let Some(d) = &m.status_detail {
                let _ = writeln!(s, "detail\t{d}");
            }
            let mut findings: Vec<&Finding> = m.findings.iter().collect();
            findings.sort_by_key(|f| f.id());
            for f in findings {
                let _ = writeln!(
                    s,
                    "finding\t{}\t{:?}\t{}\t{}",
                    f.id(),
                    f.severity(),
                    f.confidence(),
                    f.claim()
                );
                let mut ev: Vec<String> = f
                    .evidence()
                    .iter()
                    .map(|e| format!("{}:{}={}", e.source, e.field, e.value))
                    .collect();
                ev.sort();
                for line in ev {
                    let _ = writeln!(s, "evidence\t{line}");
                }
            }
        }
        s
    }

    /// SHA-256 dari [`Report::canonical`], dalam format `sha256:<hex>`.
    ///
    /// Ini **sidik isi**: stabil antar-run (tanpa `generated_at`), dipakai untuk
    /// membandingkan dua laporan tanpa peduli kapan dibuat. Bukan yang dicetak
    /// sebagai `digest:` — lihat [`Report::compute_text_digest`].
    #[must_use]
    pub fn compute_digest(&self) -> String {
        hex_digest(&sha256(self.canonical().as_bytes()))
    }

    /// SHA-256 dari teks laporan yang benar-benar ditulis ke file, **tanpa**
    /// baris `digest:` itu sendiri.
    ///
    /// Ini yang membuat laporan bisa diverifikasi pihak ketiga: yang di-hash
    /// adalah byte yang mereka pegang, bukan struktur internal yang tidak
    /// mereka lihat. Karena `generated_at` ikut tercetak, dua run menghasilkan
    /// digest berbeda — dan itu disengaja: laporan adalah dokumen pada satu
    /// titik waktu.
    #[must_use]
    pub fn compute_text_digest(&self) -> String {
        hex_digest(&sha256(self.render_body().as_bytes()))
    }

    /// Apakah digest di laporan masih cocok dengan isinya?
    ///
    /// Hanya untuk laporan di memori; CLI memakai [`Report::verify_text`] karena
    /// yang diperiksa adalah byte berkas yang dipegang pihak ketiga.
    #[cfg(test)]
    #[must_use]
    pub fn verify(&self) -> bool {
        self.compute_text_digest() == self.digest
    }

    /// Verifikasi teks laporan yang dibaca dari file, tanpa perlu mem-parse
    /// ulang isinya.
    ///
    /// Mengembalikan `Some((tercatat, dihitung))` — dua nilai itu sama bila
    /// utuh — atau `None` bila tidak ada baris `digest:` sama sekali.
    #[must_use]
    pub fn verify_text(text: &str) -> Option<(String, String)> {
        let idx = find_trailer_start(text)?;
        let claimed = text[idx..]
            .lines()
            .find(|l| l.trim_start().starts_with("digest: "))?
            .trim_start()
            .trim_start_matches("digest: ")
            .trim()
            .to_string();
        let body = &text[..idx];
        let actual = hex_digest(&sha256(body.as_bytes()));
        Some((claimed, actual))
    }

    /// Tampilan teks untuk terminal.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut s = self.render_body();
        let _ = writeln!(s, "sidik isi: {}", self.compute_digest());
        let _ = writeln!(s, "digest: {}", self.digest);
        s
    }

    /// Badan laporan tanpa baris `digest:` — inilah yang di-hash.
    #[must_use]
    fn render_body(&self) -> String {
        let mut s = String::new();
        let os = if self.machine.os_caption.is_empty() {
            self.machine.os_build.clone()
        } else {
            format!("{} {}", self.machine.os_caption, self.machine.os_build)
        };
        // Tanggal BIOS sengaja ditampilkan: tanpa itu pembaca tidak bisa
        // memverifikasi klaim "BIOS jauh lebih tua dari OS" di luar aplikasi.
        let bios = match (
            self.machine.bios_version.is_empty(),
            self.machine.bios_date.is_empty(),
        ) {
            (false, false) => format!("{} {}", self.machine.bios_version, self.machine.bios_date),
            (false, true) => self.machine.bios_version.clone(),
            (true, false) => format!("tanggal {}", self.machine.bios_date),
            (true, true) => "tidak terbaca".to_string(),
        };
        let os = if os.trim().is_empty() {
            "OS tidak terbaca".to_string()
        } else {
            os
        };
        let _ = writeln!(
            s,
            "cekbekas — {} {} (BIOS {}, {})",
            self.machine.manufacturer, self.machine.model, bios, os
        );
        let _ = writeln!(s, "diperiksa: {}", self.generated_at);
        if self.sensitive {
            let _ = writeln!(
                s,
                "PERHATIAN: laporan ini memuat identitas perangkat (serial/UUID)."
            );
        }
        let _ = writeln!(s);

        for m in &self.modules {
            let _ = writeln!(s, "[{}] {}", m.module, m.status);
            if let Some(d) = &m.status_detail {
                let _ = writeln!(s, "      {d}");
            }
            let mut findings: Vec<&Finding> = m.findings.iter().collect();
            findings.sort_by(|a, b| {
                b.severity()
                    .cmp(&a.severity())
                    .then_with(|| a.id().cmp(b.id()))
            });
            for f in findings {
                let _ = writeln!(
                    s,
                    "  [{}] {}  ({})",
                    f.severity().label(),
                    f.id(),
                    f.confidence().label()
                );
                let _ = writeln!(s, "        {}", wrap(f.claim(), 72, 8));
                let _ = writeln!(s, "        bukti:");
                for e in f.evidence() {
                    let _ = writeln!(s, "          - {}.{} = {}", e.source, e.field, e.value);
                }
                let _ = writeln!(s, "        cek sendiri: {}", wrap(f.how_to_verify(), 72, 8));
                let _ = writeln!(
                    s,
                    "        salah tuduh bila: {}",
                    wrap(f.false_positive(), 72, 8)
                );
            }
            let _ = writeln!(s);
        }

        let t = self.tally();
        let _ = writeln!(
            s,
            "Ringkasan: {} kritis, {} peringatan, {} catatan, {} info",
            t.critical, t.warn, t.notice, t.info
        );
        let _ = writeln!(s);
        let _ = writeln!(s, "Yang TIDAK diperiksa laporan ini:");
        for l in LIMITS_SUMMARY {
            let _ = writeln!(s, "  - {l}");
        }
        let _ = writeln!(s);
        s
    }
}

/// Bentuk `sha256:<hex>` dari sidik 32 byte.
fn hex_digest(h: &[u8; 32]) -> String {
    let mut out = String::from("sha256:");
    for b in h {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Offset byte awal baris `sidik isi: ` (penanda awal blok penutup), bila ada.
///
/// Dicari dari belakang dan sengaja memakai `sidik isi` karena itulah baris
/// pertama blok penutup di [`Report::render_text`]. Badan yang di-hash adalah
/// teks **sebelum** titik ini, sehingga baris `sidik isi:` dan `digest:` tidak
/// pernah ikut ter-hash (kalau ikut, digest akan bergantung pada dirinya
/// sendiri — mustahil dipenuhi).
fn find_trailer_start(text: &str) -> Option<usize> {
    let mut found = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_start().starts_with("sidik isi: ") {
            found = Some(offset);
        }
        offset += line.len();
    }
    found
}

fn wrap(text: &str, width: usize, indent: usize) -> String {
    let mut out = String::new();
    let mut col = 0;
    for word in text.split_whitespace() {
        if col + word.len() + 1 > width && col > 0 {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            col = 0;
        } else if col > 0 {
            out.push(' ');
            col += 1;
        }
        out.push_str(word);
        col += word.len();
    }
    out
}

/// Severity yang dihitung dari semua modul, untuk header ringkas.
#[must_use]
pub fn worst_severity(findings: &[&Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity()).max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cekbekas_core::{Evidence, Finding, ModuleId, Severity};

    fn finding() -> Finding {
        Finding::builder("BAT-003", ModuleId::Battery, Severity::Warn, "wear 6,21%")
            .confidence(cekbekas_core::Confidence::Medium)
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .how_to_verify("powercfg /batteryreport")
            .false_positive("kalibrasi BMS")
            .build()
            .unwrap()
    }

    fn sample_report() -> Report {
        Report::new(
            "2026-12-10T19:40:00+07:00",
            Machine {
                manufacturer: "TIMI".into(),
                model: "RedmiBook 15".into(),
                bios_version: "RMATG5B1P0305".into(),
                bios_date: "2021-05-21".into(),
                os_caption: "Windows 11 Home".into(),
                os_build: "10.0.26300".into(),
                os_install_date: "2026-08-30".into(),
            },
            vec![ModuleSection {
                module: ModuleId::Battery,
                status: "ok".into(),
                status_detail: None,
                findings: vec![finding()],
            }],
        )
    }

    #[test]
    fn digest_is_stable_across_runs() {
        let a = sample_report();
        let b = Report::new(
            "2026-12-11T08:00:00+07:00",
            a.machine.clone(),
            a.modules.clone(),
        );
        // Sidik isi stabil walau waktu berbeda...
        assert_eq!(
            a.compute_digest(),
            b.compute_digest(),
            "generated_at tidak boleh ikut sidik isi"
        );
        // ...tapi digest dokumen memang berbeda, karena yang di-hash adalah
        // teks yang memuat jam pemeriksaan.
        assert_ne!(a.digest, b.digest);
        assert!(a.verify());
        assert!(b.verify());
    }

    #[test]
    fn digest_is_deterministic_for_same_input() {
        let a = sample_report();
        let b = sample_report();
        assert_eq!(a.digest, b.digest);
    }

    #[test]
    fn verify_text_accepts_untouched_report() {
        let text = sample_report().render_text();
        let (claimed, actual) = Report::verify_text(&text).expect("harus ada digest");
        assert_eq!(claimed, actual, "laporan yang tidak diubah harus lolos");
    }

    #[test]
    fn verify_text_detects_single_character_edit() {
        let text = sample_report().render_text();
        let tampered = text.replace("CycleCount = 1", "CycleCount = 812");
        assert_ne!(
            text, tampered,
            "prasyarat: penggantian harus benar-benar terjadi"
        );
        let (claimed, actual) = Report::verify_text(&tampered).expect("harus ada digest");
        assert_ne!(claimed, actual, "satu angka diubah harus ketahuan");
    }

    #[test]
    fn verify_text_returns_none_without_digest_line() {
        assert!(Report::verify_text("laporan tanpa penutup").is_none());
    }

    #[test]
    fn digest_changes_when_a_finding_changes() {
        let mut r = sample_report();
        let original = r.digest.clone();
        r.modules[0].findings[0] =
            Finding::builder("BAT-003", ModuleId::Battery, Severity::Critical, "wear 55%")
                .confidence(cekbekas_core::Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
                .how_to_verify("powercfg")
                .false_positive("kalibrasi")
                .build()
                .unwrap();
        assert_ne!(r.compute_digest(), original);
    }

    #[test]
    fn verify_fails_when_field_tampered_after_hashing() {
        let mut r = sample_report();
        r.machine.model = "Diganti".into();
        assert!(!r.verify(), "digest lama harus ditolak setelah isi diubah");
    }
    #[test]
    fn limits_are_always_rendered() {
        let text = sample_report().render_text();
        assert!(text.contains("Yang TIDAK diperiksa"));
        assert!(text.contains("dead pixel"));
        assert!(text.contains("thermal throttling"));
    }

    #[test]
    fn text_report_shows_verification_and_false_positive() {
        let text = sample_report().render_text();
        assert!(text.contains("cek sendiri:"));
        assert!(text.contains("salah tuduh bila:"));
        assert!(text.contains("powercfg-xml.CycleCount = 1"));
    }

    #[test]
    fn worst_severity_picks_highest() {
        let f = finding();
        assert_eq!(worst_severity(&[&f]), Some(Severity::Warn));
        assert_eq!(worst_severity(&[]), None);
    }
}
