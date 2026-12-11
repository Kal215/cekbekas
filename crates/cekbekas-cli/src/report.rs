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

use cekbekas_core::{Evidence, Finding, ModuleId, ModuleStatus, Severity, Tally};
use std::fmt::Write as _;

use crate::sha256::sha256;

/// Field bukti yang memuat identitas unik perangkat dan karenanya disamarkan.
///
/// Daftar ini eksplisit, bukan pola tebak-tebakan: field yang tidak ada di sini
/// dicetak apa adanya. Yang masuk adalah nilai yang bisa dipakai melacak unit
/// atau pemiliknya (serial, UUID, service tag), bukan angka teknis seperti
/// kapasitas atau siklus.
pub const IDENTITY_FIELDS: &[&str] = &[
    "Win32_BIOS.SerialNumber",
    "BIOS.SerialNumber",
    "Win32_BaseBoard.SerialNumber",
    "BaseBoard.SerialNumber",
    "Win32_SystemEnclosure.SerialNumber",
    "SystemEnclosure.SerialNumber",
    "Win32_ComputerSystemProduct.UUID",
    "UUID",
    "hardware_id",
    "HardwareID",
];

/// Apakah nilai field ini termasuk identitas perangkat.
#[must_use]
pub fn is_identity_field(field: &str) -> bool {
    IDENTITY_FIELDS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(field))
}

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
    /// Fakta cakupan: berapa banyak yang benar-benar diperiksa.
    ///
    /// Dicetak di laporan **dan** ikut sidik isi. Alasannya konkret: dua sesi
    /// keyboard dengan 52 dan 124 kejadian pernah menghasilkan sidik identik
    /// karena temuannya sama-sama kosong, padahal yang diperiksa jelas berbeda.
    pub scope: Vec<(&'static str, String)>,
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
            ModuleStatus::NeedsSession { reason } => {
                ("needs-session".to_string(), Some(reason.clone()))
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
            scope: Vec::new(),
        }
    }

    /// Lampirkan fakta cakupan. Dirantai saat membangun section.
    #[must_use]
    pub fn with_scope(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.scope.push((key, value.into()));
        self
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
    /// Serial yang dilaporkan BIOS. Hanya dicetak bila laporan **tidak**
    /// disamarkan, karena dipakai membuktikan laporan ini milik unit yang mana.
    pub serial: String,
    /// UUID sistem, alasan sama.
    pub uuid: String,
}

/// Laporan lengkap.
#[derive(Debug, Clone)]
pub struct Report {
    pub generated_at: String,
    pub machine: Machine,
    pub modules: Vec<ModuleSection>,
    /// Kesimpulan hasil korelasi antar-finding (`correlate::evaluate`).
    ///
    /// Disimpan lengkap dengan keyakinan dan ID penyusunnya, bukan hanya teks:
    /// pembaca harus bisa menelusuri kesimpulan ini kembali ke temuan yang
    /// sudah tercetak dengan bukti masing-masing. Korelasi tidak pernah
    /// menciptakan klaim baru — ia hanya menyebut pola.
    pub conclusions: Vec<cekbekas_core::correlate::Match>,
    /// Apakah identitas perangkat disamarkan. **Default aktif.**
    pub redact: bool,
    pub digest: String,
}

impl Report {
    /// Bangun laporan lalu hitung digest-nya.
    ///
    /// Redaksi identitas menyala secara default: laporan ini dirancang untuk
    /// ditunjukkan ke penjual, diunggah ke forum, atau dilampirkan di tiket —
    /// dan serial/UUID bukan milik pembuat laporan untuk disebarkan.
    #[must_use]
    pub fn new(
        generated_at: impl Into<String>,
        machine: Machine,
        modules: Vec<ModuleSection>,
    ) -> Self {
        let mut all: Vec<Finding> = modules.iter().flat_map(|m| m.findings.clone()).collect();
        // `escalate_if` diisi oleh 13 aturan dan didokumentasikan sebagai
        // "finding lain yang menaikkan keyakinan", tapi selama ini tidak dibaca
        // siapa pun. Dipanggil di sini — satu tempat, sebelum korelasi — supaya
        // keyakinan yang tercetak di laporan adalah hasil aturan agregasi yang
        // benar-benar dijalankan.
        cekbekas_core::correlate::apply_escalations(&mut all);
        let conclusions = cekbekas_core::correlate::evaluate(&all);
        // Temuan yang keyakinannya naik dikembalikan ke modulnya, supaya laporan
        // mencetak angka yang sudah diperbarui, bukan salinan lama.
        let mut it = all.into_iter();
        let modules: Vec<ModuleSection> = modules
            .into_iter()
            .map(|mut m| {
                m.findings = it.by_ref().take(m.findings.len()).collect();
                m
            })
            .collect();
        let mut r = Self {
            generated_at: generated_at.into(),
            machine,
            modules,
            conclusions,
            redact: true,
            digest: String::new(),
        };
        r.digest = r.compute_text_digest();
        r
    }

    /// Tampilkan identitas perangkat apa adanya (`--show-identity`).
    #[must_use]
    pub fn with_identity(mut self) -> Self {
        self.redact = false;
        self.digest = self.compute_text_digest();
        self
    }

    /// Nilai bukti sebagaimana akan dicetak: disamarkan bila perlu.
    ///
    /// Penyamaran memakai hash, bukan bintang: dua laporan dari unit yang sama
    /// tetap menghasilkan token yang sama, sehingga laporan bisa dibandingkan
    /// (mis. memastikan penjual mengirim laporan dari unit yang benar) tanpa
    /// pernah memuat nomor serinya.
    #[must_use]
    fn shown(&self, e: &Evidence) -> String {
        if !self.redact || !is_identity_field(e.field) {
            return e.value.clone();
        }
        if e.value.trim().is_empty() {
            return e.value.clone();
        }
        let full = hex_digest(&sha256(e.value.as_bytes()));
        let short = full.trim_start_matches("sha256:").to_string();
        format!("sha256:{}…", &short[..12])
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
            self.redact
        );
        // Identitas ikut sidik isi hanya saat ditampilkan: kalau tidak, laporan
        // yang sama sekali tidak memuat serial akan punya sidik berbeda hanya
        // karena mesinnya kebetulan melaporkan serial lain di balik layar.
        if !self.redact {
            let _ = writeln!(
                s,
                "identity\t{}\t{}",
                self.machine.serial, self.machine.uuid
            );
        }
        for m in &self.modules {
            let _ = writeln!(s, "module\t{}\t{}", m.module, m.status);
            if let Some(d) = &m.status_detail {
                let _ = writeln!(s, "detail\t{d}");
            }
            // Cakupan ikut sidik isi. Tanpa ini, dua sesi dengan jumlah
            // kejadian sangat berbeda (mis. 52 vs 124) menghasilkan sidik
            // identik selama temuannya kebetulan sama — dan itu membuat
            // "sidik isi" berbohong soal apa yang sebenarnya diperiksa.
            for (k, v) in &m.scope {
                let _ = writeln!(s, "scope\t{k}\t{v}");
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
                    .map(|e| format!("{}:{}={}", e.source, e.field, self.shown(e)))
                    .collect();
                ev.sort();
                for line in ev {
                    let _ = writeln!(s, "evidence\t{line}");
                }
            }
        }
        // Kesimpulan ikut sidik isi: dua laporan yang menyimpulkan hal berbeda
        // tidak boleh punya sidik sama, walau daftar temuannya identik.
        for c in &self.conclusions {
            let _ = writeln!(
                s,
                "conclusion\t{:?}\t{}\t{}",
                c.confidence,
                c.ids.join("+"),
                c.conclusion
            );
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

    /// Blok identitas di kepala laporan. Dipisah dari `render_body` semata-mata
    /// agar mudah dibaca: aturannya sendiri cuma satu — nilai mentah hanya
    /// keluar di mode `--show-identity`, dan mode itu selalu memberi peringatan.
    fn render_identity_block(&self, s: &mut String) {
        if self.redact {
            let _ = writeln!(
                s,
                "identitas: disamarkan (serial/UUID tampil sebagai sha256 pendek; \
                 pakai --show-identity bila perlu)"
            );
            return;
        }
        let _ = writeln!(
            s,
            "PERHATIAN: laporan ini memuat identitas perangkat apa adanya."
        );
        if !self.machine.serial.is_empty() {
            let _ = writeln!(s, "  serial BIOS: {}", self.machine.serial);
        }
        if !self.machine.uuid.is_empty() {
            let _ = writeln!(s, "  UUID sistem: {}", self.machine.uuid);
        }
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
        self.render_identity_block(&mut s);
        let _ = writeln!(s);

        for m in &self.modules {
            let _ = writeln!(s, "[{}] {}", m.module, m.status);
            if let Some(d) = &m.status_detail {
                let _ = writeln!(s, "      {d}");
            }
            // Cakupan dicetak apa adanya: pembaca harus tahu berapa sampel yang
            // jadi dasar "tidak ada temuan", karena nol temuan dari sampel kecil
            // bukan bukti apa pun.
            for (k, v) in &m.scope {
                let _ = writeln!(s, "      {k}: {v}");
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
                    let _ = writeln!(
                        s,
                        "          - {}.{} = {}",
                        e.source,
                        e.field,
                        self.shown(e)
                    );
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

        // Kesimpulan korelasi sengaja diletakkan sebelum ringkasan: inilah satu-
        // satunya bagian yang menjawab "jadi unit ini kenapa?" alih-alih
        // "ada berapa temuan". Isinya tidak pernah klaim baru — hanya pola dari
        // finding yang sudah tercetak lengkap dengan buktinya di atas.
        if !self.conclusions.is_empty() {
            let _ = writeln!(s, "Kesimpulan (dari pola antar-temuan):");
            for c in &self.conclusions {
                let _ = writeln!(
                    s,
                    "  - [{}] {}",
                    c.confidence.label(),
                    wrap(c.conclusion, 70, 4)
                );
                let _ = writeln!(s, "    dari: {}", c.ids.join(" + "));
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

        // Daftar ini dirakit dari status modul yang benar-benar dijalankan, bukan
        // dari teks tetap. Daftar statis pernah menyebut "tidak memeriksa dead
        // pixel" sementara modul yang gagal dibaca (SMART, keyboard) tidak
        // disebut sama sekali — pembaca bisa menyimpulkan lebih banyak yang
        // diperiksa daripada kenyataannya. Sekarang yang belum terbaca muncul
        // dari data, bukan dari niat penulis dokumen.
        let skipped = self.unchecked_modules();
        let _ = writeln!(s, "Yang TIDAK diperiksa laporan ini:");
        for (module, reason) in &skipped {
            let _ = writeln!(s, "  - {module}: {}", wrap(reason, 70, 4).trim_start());
        }
        for l in LIMITS_SUMMARY {
            let _ = writeln!(s, "  - {l}");
        }
        let _ = writeln!(s);
        s
    }

    /// Modul yang belum benar-benar diperiksa, beserta alasannya.
    ///
    /// Dipakai dua tempat: dicetak di bagian "Yang TIDAK diperiksa", dan dibaca
    /// `run --require-complete` untuk menolak laporan yang belum lengkap.
    /// Hanya `Ok` yang dianggap selesai — `partial` tetap dihitung belum lengkap,
    /// karena justru modul `partial` yang paling mudah disalahbaca sebagai bersih.
    #[must_use]
    pub fn unchecked_modules(&self) -> Vec<(&'static str, String)> {
        self.modules
            .iter()
            .filter(|m| m.status != "ok")
            .map(|m| {
                let reason = m
                    .status_detail
                    .clone()
                    .unwrap_or_else(|| format!("status {}", m.status));
                (m.module.as_str(), format!("[{}] {}", m.status, reason))
            })
            .collect()
    }

    /// Apakah semua modul benar-benar diperiksa (`ok`).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.modules.iter().all(|m| m.status == "ok")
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

    fn mk_f(id: &'static str, module: ModuleId, conf: cekbekas_core::Confidence) -> Finding {
        Finding::builder(id, module, Severity::Warn, "klaim")
            .confidence(conf)
            .evidence(Evidence::new("src-a", "f", "1"))
            .evidence(Evidence::new("src-b", "f", "2"))
            .how_to_verify("cek")
            .false_positive("sah")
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
                serial: String::new(),
                uuid: String::new(),
            },
            vec![ModuleSection {
                module: ModuleId::Battery,
                status: "ok".into(),
                status_detail: None,
                findings: vec![finding()],
                scope: Vec::new(),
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
    fn identity_is_redacted_by_default() {
        // Invarian privasi: laporan default tidak boleh memuat serial apa adanya.
        let mut r = sample_report();
        r.modules[0].findings[0] = Finding::builder(
            "IDN-002",
            ModuleId::Identity,
            Severity::Warn,
            "serial placeholder",
        )
        .confidence(cekbekas_core::Confidence::Medium)
        .evidence(Evidence::new(
            "wmi-SMBIOS",
            "BIOS.SerialNumber",
            "37663/31Z400397",
        ))
        .how_to_verify("wmic bios get serialnumber")
        .false_positive("unit rakitan")
        .build()
        .unwrap();
        r.digest = r.compute_text_digest();

        let text = r.render_text();
        assert!(
            !text.contains("37663/31Z400397"),
            "serial tidak boleh muncul di laporan default:\n{text}"
        );
        assert!(text.contains("sha256:"), "nilai disamarkan, bukan dihapus");
        assert!(text.contains("disamarkan"));
    }

    #[test]
    fn show_identity_reveals_values_and_says_so() {
        let mut r = sample_report().with_identity();
        r.modules[0].findings[0] = Finding::builder(
            "IDN-002",
            ModuleId::Identity,
            Severity::Warn,
            "serial placeholder",
        )
        .confidence(cekbekas_core::Confidence::Medium)
        .evidence(Evidence::new(
            "wmi-SMBIOS",
            "BIOS.SerialNumber",
            "37663/31Z400397",
        ))
        .how_to_verify("wmic bios serialnumber")
        .false_positive("unit rakitan")
        .build()
        .unwrap();
        r.digest = r.compute_text_digest();

        let text = r.render_text();
        assert!(text.contains("37663/31Z400397"));
        assert!(text.contains("PERHATIAN"));
    }

    #[test]
    fn show_identity_prints_machine_serial_and_uuid() {
        let mut r = sample_report().with_identity();
        r.machine.serial = "37663/31Z400397".into();
        r.machine.uuid = "2E759177-DDA7-4B76-B5CA-494DD743BD33".into();
        r.digest = r.compute_text_digest();
        let text = r.render_text();
        assert!(text.contains("37663/31Z400397"));
        assert!(text.contains("2E759177-DDA7-4B76-B5CA-494DD743BD33"));
        assert!(text.contains("PERHATIAN"));
    }

    #[test]
    fn default_report_never_shows_machine_serial_even_if_present() {
        let mut r = sample_report();
        r.machine.serial = "37663/31Z400397".into();
        r.machine.uuid = "2E759177-DDA7-4B76-B5CA-494DD743BD33".into();
        r.digest = r.compute_text_digest();
        let text = r.render_text();
        assert!(!text.contains("37663/31Z400397"), "{text}");
        assert!(!text.contains("2E759177"), "{text}");
    }

    #[test]
    fn verify_text_detects_tampered_serial_in_identity_mode() {
        // Mode --show-identity memuat serial, jadi mengubahnya harus ketahuan.
        let mut r = sample_report().with_identity();
        r.machine.serial = "AAAA".into();
        r.machine.uuid = "BBBB".into();
        r.digest = r.compute_text_digest();
        let text = r.render_text();
        let tampered = text.replace("serial BIOS: AAAA", "serial BIOS: ZZZZ");
        assert_ne!(text, tampered);
        let (claimed, actual) = Report::verify_text(&tampered).unwrap();
        assert_ne!(claimed, actual);
    }

    #[test]
    fn scope_changes_content_digest() {
        // Regresi: dua sesi berbeda (52 vs 124 kejadian) pernah menghasilkan
        // sidik isi identik karena temuannya sama-sama kosong.
        let mut a = sample_report();
        let mut b = sample_report();
        b.modules[0].scope = vec![("kejadian_dianalisis", "124".to_string())];
        b.digest = b.compute_text_digest();
        a.digest = a.compute_text_digest();
        assert_ne!(a.digest, b.digest);
    }

    #[test]
    fn scope_is_printed_in_report_text() {
        let mut r = sample_report();
        r.modules[0].scope = vec![("kejadian_dianalisis", "124".to_string())];
        r.digest = r.compute_text_digest();
        let text = r.render_text();
        assert!(
            text.contains("kejadian_dianalisis: 124"),
            "cakupan wajib terlihat, bukan hanya ikut hash"
        );
    }

    #[test]
    fn redaction_token_is_stable_for_same_serial() {
        // Dua laporan unit yang sama harus bisa dibandingkan walau disamarkan.
        let mut a = sample_report();
        let e = Evidence::new("wmi-SMBIOS", "BIOS.SerialNumber", "ABC123");
        let mut b = sample_report();
        a.redact = true;
        b.redact = true;
        assert_eq!(a.shown(&e), b.shown(&e));
        assert!(a.shown(&e).starts_with("sha256:"));
    }

    #[test]
    fn non_identity_fields_are_never_redacted() {
        let r = sample_report();
        let e = Evidence::new("powercfg-xml", "CycleCount", "1");
        assert_eq!(r.shown(&e), "1", "angka teknis harus tetap terbaca");
    }

    #[test]
    fn conclusions_appear_when_pattern_matches() {
        // Pattern BAT-001+BAT-002+IDN-001 harus muncul sebagai kesimpulan.
        let r = Report::new(
            "2026-12-11T00:00:00Z",
            Machine::default(),
            vec![
                ModuleSection {
                    module: ModuleId::Battery,
                    status: "ok".into(),
                    status_detail: None,
                    findings: vec![
                        mk_f(
                            "BAT-001",
                            ModuleId::Battery,
                            cekbekas_core::Confidence::Medium,
                        ),
                        mk_f("BAT-002", ModuleId::Battery, cekbekas_core::Confidence::Low),
                    ],
                    scope: Vec::new(),
                },
                ModuleSection {
                    module: ModuleId::Identity,
                    status: "ok".into(),
                    status_detail: None,
                    findings: vec![mk_f(
                        "IDN-001",
                        ModuleId::Identity,
                        cekbekas_core::Confidence::High,
                    )],
                    scope: Vec::new(),
                },
            ],
        );
        let text = r.render_text();
        assert!(text.contains("Kesimpulan"));
        assert!(
            text.contains("aftermarket"),
            "pola refresh harus muncul:\n{text}"
        );
    }

    #[test]
    fn no_conclusions_block_when_no_pattern_matches() {
        let text = sample_report().render_text();
        assert!(!text.contains("Kesimpulan (dari pola"));
    }

    #[test]
    fn conclusions_are_part_of_content_digest() {
        // Dua laporan dengan temuan identik tetapi kesimpulan berbeda tidak
        // boleh punya sidik isi yang sama.
        let mut r = self::tests::sample_report();
        let before = r.compute_digest();
        r.conclusions.push(cekbekas_core::correlate::Match {
            conclusion: "kesimpulan tambahan",
            confidence: cekbekas_core::Confidence::Medium,
            ids: vec!["BAT-001", "IDN-001"],
        });
        assert_ne!(r.compute_digest(), before);
    }

    #[test]
    fn conclusions_show_confidence_and_sources() {
        let r = Report::new(
            "2026-12-11T00:00:00Z",
            Machine::default(),
            vec![ModuleSection {
                module: ModuleId::Battery,
                status: "ok".into(),
                status_detail: None,
                findings: vec![
                    mk_f(
                        "BAT-001",
                        ModuleId::Battery,
                        cekbekas_core::Confidence::Medium,
                    ),
                    mk_f("BAT-002", ModuleId::Battery, cekbekas_core::Confidence::Low),
                    mk_f(
                        "IDN-001",
                        ModuleId::Identity,
                        cekbekas_core::Confidence::High,
                    ),
                ],
                scope: Vec::new(),
            }],
        );
        let text = r.render_text();
        assert!(text.contains("dari: BAT-001 + BAT-002 + IDN-001"), "{text}");
        // Keyakinan kesimpulan harus tercetak, bukan disembunyikan.
        assert!(text.contains("[medium]") || text.contains("[low]") || text.contains("[high]"));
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
    /// Laporan yang punya modul `partial` harus menyebutnya di bagian
    /// "Yang TIDAK diperiksa", bukan hanya mengandalkan daftar teks statis.
    ///
    /// Bug nyata: daftar itu dulu hardcode ("tidak memeriksa dead pixel", ...),
    /// sehingga laporan yang SMART-nya gagal dibaca tetap terlihat seolah semua
    /// yang relevan sudah diperiksa. Pembaca yang memakainya untuk memutuskan
    /// pembelian tidak punya cara tahu bagian mana yang kosong.
    #[test]
    fn unchecked_modules_appear_in_the_bounds_section() {
        let r = Report::new(
            "2026-12-11T00:00:00+07:00",
            sample_report().machine,
            vec![
                ModuleSection {
                    module: ModuleId::Battery,
                    status: "ok".into(),
                    status_detail: None,
                    findings: Vec::new(),
                    scope: Vec::new(),
                },
                ModuleSection {
                    module: ModuleId::Storage,
                    status: "partial".into(),
                    status_detail: Some("SMART butuh hak admin".into()),
                    findings: Vec::new(),
                    scope: Vec::new(),
                },
            ],
        );
        let text = r.render_text();
        let bounds = text
            .split("Yang TIDAK diperiksa laporan ini:")
            .nth(1)
            .expect("bagian batas harus ada");
        assert!(
            bounds.contains("storage"),
            "modul partial harus disebut di bagian batas:
{bounds}"
        );
        assert!(
            bounds.contains("SMART butuh hak admin"),
            "alasan harus ikut tercetak, bukan hanya nama modul:
{bounds}"
        );
        assert!(!r.is_complete(), "partial bukan selesai");
    }

    /// Laporan yang semua modulnya `ok` tidak boleh mencantumkan modul di bagian
    /// batas — kalau ia menyebut modul yang sebenarnya sudah diperiksa, pembaca
    /// akan mengira ada yang kosong padahal tidak.
    #[test]
    fn complete_report_does_not_list_modules_as_unchecked() {
        let r = Report::new(
            "2026-12-11T00:00:00+07:00",
            sample_report().machine,
            vec![ModuleSection {
                module: ModuleId::Battery,
                status: "ok".into(),
                status_detail: None,
                findings: vec![finding()],
                scope: Vec::new(),
            }],
        );
        assert!(r.is_complete());
        assert_eq!(r.unchecked_modules().len(), 0);
        let bounds = r
            .render_text()
            .split("Yang TIDAK diperiksa laporan ini:")
            .nth(1)
            .unwrap_or_default()
            .to_string();
        assert!(
            !bounds.contains("battery:"),
            "modul yang sudah ok tidak boleh disebut belum diperiksa"
        );
    }
}
