//! Model inti: `Finding`, `Evidence`, dan invarian yang menjaganya.
//!
//! Invarian yang **dipaksakan oleh tipe dan tes**, bukan oleh niat baik:
//!
//! 1. `Finding` tidak bisa dibuat tanpa `how_to_verify` dan `false_positive`.
//! 2. `Confidence::High` mensyaratkan bukti dari minimal dua sumber berbeda
//!    (lihat [`Confidence::justified_by`]).
//! 3. `id` dan `claim` tidak boleh kosong.
//!
//! Lihat `docs/FINDINGS.md` untuk katalog temuan dan `docs/PLAN.md` §2.

use std::fmt;

/// Tingkat keparahan, dipetakan ke keputusan pembeli (FINDINGS.md §0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Konteks saja, tidak memengaruhi keputusan.
    Info,
    /// Dicatat, bukan deal-breaker.
    Notice,
    /// Nego, atau minta komponen diganti lebih dulu.
    Warn,
    /// Mundur, kecuali harga turun drastis.
    Critical,
}

impl Severity {
    /// Label pendek untuk output teks.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Notice => "NOTE",
            Self::Warn => "WARN",
            Self::Critical => "CRIT",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Tingkat keyakinan. Tidak boleh dipromosikan tanpa bukti tambahan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Inferensi (mis. pola tanggal). Hanya untuk "periksa lebih lanjut".
    Low,
    /// Satu sumber, tanpa pembanding. Cukup untuk "tanya penjual".
    Medium,
    /// Satu sumber otoritatif **dan** konsisten dengan sumber lain.
    High,
}

impl Confidence {
    /// Apakah bukti yang ada cukup untuk menjustifikasi tingkat ini?
    ///
    /// Ini jantung integritas proyek: `High` mustahil tanpa ≥2 sumber berbeda,
    /// sehingga klaim percaya-diri-tinggi tidak bisa muncul dari satu sensor.
    #[must_use]
    pub fn justified_by(self, evidence: &[Evidence]) -> bool {
        match self {
            Self::Low | Self::Medium => !evidence.is_empty(),
            Self::High => distinct_sources(evidence) >= 2,
        }
    }

    /// Naikkan satu tingkat, berhenti di `High`.
    #[must_use]
    pub const fn bump(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium | Self::High => Self::High,
        }
    }

    /// Label pendek untuk output teks.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

fn distinct_sources(evidence: &[Evidence]) -> usize {
    let mut seen: Vec<&str> = Vec::new();
    for e in evidence {
        if !seen.contains(&e.source) {
            seen.push(e.source);
        }
    }
    seen.len()
}

/// Modul pemeriksa. Satu modul = satu sumber data besar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleId {
    Battery,
    Storage,
    Firmware,
    Identity,
    Input,
    Stability,
    Display,
    Cpu,
}

impl ModuleId {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Battery => "battery",
            Self::Storage => "storage",
            Self::Firmware => "firmware",
            Self::Identity => "identity",
            Self::Input => "input",
            Self::Stability => "stability",
            Self::Display => "display",
            Self::Cpu => "cpu",
        }
    }

    /// Prefiks ID temuan yang sah untuk modul ini (`docs/FINDINGS.md`).
    #[must_use]
    pub const fn id_prefix(self) -> &'static str {
        match self {
            Self::Battery => "BAT",
            Self::Storage => "STO",
            Self::Firmware => "FIR",
            Self::Identity => "IDN",
            Self::Input => "KEY",
            Self::Stability => "STB",
            Self::Display => "DSP",
            Self::Cpu => "CPU",
        }
    }

    /// Modul yang memiliki prefiks ID ini, bila ada.
    ///
    /// Dipakai lapisan korelasi dan alat bantu laporan untuk memetakan
    /// `"BAT-001"` kembali ke modulnya tanpa memelihara tabel kedua.
    #[must_use]
    pub fn from_prefix(prefix: &str) -> Option<Self> {
        match prefix {
            "BAT" => Some(Self::Battery),
            "STO" => Some(Self::Storage),
            "FIR" => Some(Self::Firmware),
            "IDN" => Some(Self::Identity),
            "KEY" => Some(Self::Input),
            "STB" => Some(Self::Stability),
            "DSP" => Some(Self::Display),
            "CPU" => Some(Self::Cpu),
            _ => None,
        }
    }
}

impl fmt::Display for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Status hasil menjalankan satu modul.
///
/// "Tidak bisa diperiksa" adalah **hasil yang sah**, bukan error. Ini yang
/// membuat laporan bisa dipercaya: pembeli tahu modul mana yang kosong dan kenapa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleStatus {
    /// Semua sumber data yang diperlukan terbaca.
    Ok,
    /// Sebagian terbaca; sebagian butuh privilege atau sensor tidak ada.
    Partial { missing: Vec<String> },
    /// Butuh hak administrator untuk membaca sumbernya.
    NeedsAdmin { reason: String },
    /// Tidak tersedia di mesin ini (tidak ada baterai, bukan laptop, dst).
    Unavailable { reason: String },
    /// Butuh sesi interaktif atau tindakan manusia, **bukan** privilege.
    ///
    /// # Kenapa ini varian terpisah dari [`ModuleStatus::NeedsAdmin`]
    ///
    /// Modul `input` sempat dilaporkan sebagai `needs-admin` padahal uji keyboard
    /// tidak butuh administrator sama sekali — ia butuh manusia yang menekan
    /// tombol selama beberapa detik, karena rekaman Raw Input hanya bermakna
    /// kalau ada ketikan nyata. Menyebutnya `needs-admin` membuat pembaca
    /// menyimpulkan "jalankan sebagai admin" dan tetap tidak mendapat apa pun.
    /// Status yang salah lebih buruk daripada tidak ada status: ia mengarahkan
    /// orang ke tindakan yang tidak akan menyelesaikan masalah.
    NeedsSession { reason: String },
}

impl ModuleStatus {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial { .. } => "partial",
            Self::NeedsAdmin { .. } => "needs-admin",
            Self::Unavailable { .. } => "unavailable",
            Self::NeedsSession { .. } => "needs-session",
        }
    }
}

/// Satu potong data mentah yang mendukung sebuah klaim.
///
/// `value` menyimpan nilai **apa adanya** (termasuk string kosong kalau memang
/// kosong) supaya pembaca laporan bisa memverifikasi sendiri.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Asal data, mis. `"powercfg-xml"`, `"wmi-root\\wmi"`, `"smbios"`.
    pub source: &'static str,
    /// Nama field, mis. `"CycleCount"`.
    pub field: &'static str,
    /// Nilai mentah.
    pub value: String,
    /// Catatan tambahan, mis. `"kosong"` atau `"gagal dibaca"`.
    pub note: Option<String>,
}

impl Evidence {
    #[must_use]
    pub fn new(source: &'static str, field: &'static str, value: impl Into<String>) -> Self {
        Self {
            source,
            field,
            value: value.into(),
            note: None,
        }
    }

    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

/// Error saat mencoba membangun `Finding` yang melanggar invarian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingError {
    /// `how_to_verify` kosong — temuan tanpa cara verifikasi tidak boleh ada.
    MissingHowToVerify,
    /// `false_positive` kosong — temuan tanpa risiko salah tuduh tidak boleh ada.
    MissingFalsePositive,
    /// `claim` kosong.
    EmptyClaim,
    /// Format `id` tidak `PREFIX-NNN`.
    MalformedId(String),
    /// Prefiks `id` tidak cocok dengan modulnya.
    IdModuleMismatch { id: String, module: ModuleId },
    /// Tingkat keyakinan tidak didukung bukti yang diberikan.
    UnjustifiedConfidence {
        confidence: Confidence,
        sources: usize,
    },
}

impl fmt::Display for FindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHowToVerify => f.write_str(
                "finding without how_to_verify is rejected: a claim nobody can \
                 re-check is advertising, not a finding",
            ),
            Self::MissingFalsePositive => f.write_str(
                "finding without false_positive is rejected: we must state what \
                 legitimate condition produces the same claim",
            ),
            Self::EmptyClaim => f.write_str("finding claim must not be empty"),
            Self::MalformedId(id) => {
                write!(f, "malformed finding id {id:?}: expected PREFIX-NNN")
            }
            Self::IdModuleMismatch { id, module } => write!(
                f,
                "finding id {id:?} does not belong to module {module} \
                 (expected prefix {})",
                module.id_prefix()
            ),
            Self::UnjustifiedConfidence {
                confidence,
                sources,
            } => write!(
                f,
                "confidence {confidence} needs more evidence than {sources} \
                 distinct source(s); High requires >= 2"
            ),
        }
    }
}

impl std::error::Error for FindingError {}

/// Satu temuan, lengkap dengan bukti dan cara verifikasinya.
///
/// Dibangun lewat [`Finding::builder`] supaya invarian tidak bisa dilewati.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    id: &'static str,
    module: ModuleId,
    severity: Severity,
    confidence: Confidence,
    claim: String,
    evidence: Vec<Evidence>,
    how_to_verify: String,
    false_positive: String,
    escalate_if: Vec<&'static str>,
}

impl Finding {
    /// Mulai membangun temuan.
    #[must_use]
    pub fn builder(
        id: &'static str,
        module: ModuleId,
        severity: Severity,
        claim: impl Into<String>,
    ) -> FindingBuilder {
        FindingBuilder {
            id,
            module,
            severity,
            confidence: Confidence::Low,
            claim: claim.into(),
            evidence: Vec::new(),
            how_to_verify: String::new(),
            false_positive: String::new(),
            escalate_if: Vec::new(),
        }
    }

    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn module(&self) -> ModuleId {
        self.module
    }

    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    #[must_use]
    pub fn claim(&self) -> &str {
        &self.claim
    }

    #[must_use]
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    #[must_use]
    pub fn how_to_verify(&self) -> &str {
        &self.how_to_verify
    }

    #[must_use]
    pub fn false_positive(&self) -> &str {
        &self.false_positive
    }

    #[must_use]
    pub fn escalate_if(&self) -> &[&'static str] {
        &self.escalate_if
    }

    /// Naikkan keyakinan satu tingkat karena finding lain yang sepakat.
    ///
    /// # Kenapa ini method, bukan field yang diabaikan
    ///
    /// Versi pertama proyek mengisi `escalate_if` di 13 aturan dan
    /// mendokumentasikannya sebagai "finding lain yang menaikkan keyakinan",
    /// tetapi tidak ada kode yang membacanya. Field yang diisi tapi tidak pernah
    /// dipakai adalah janji kosong: dokumentasi menyebut fitur yang tidak ada,
    /// dan tidak ada test yang bisa menangkapnya karena tidak ada yang gagal.
    ///
    /// Sekarang `correlate::apply_escalations` memanggil ini untuk tiap finding
    /// yang syaratnya terpenuhi.
    ///
    /// # Invarian
    ///
    /// `High` hanya diberikan bila `evidence` gabungan memang cukup
    /// (`Confidence::justified_by`). Keyakinan tidak pernah **turun** di sini —
    /// fungsi ini hanya dipanggil saat pola cocok.
    pub fn escalate_confidence(&mut self, evidence: &[Evidence]) -> bool {
        if self.confidence == Confidence::High {
            return false;
        }
        let bumped = self.confidence.bump();
        if !bumped.justified_by(evidence) {
            return false;
        }
        self.confidence = bumped;
        true
    }
}

/// Builder untuk [`Finding`]. Tidak bisa `.build()` kalau invarian dilanggar.
#[derive(Debug, Clone)]
pub struct FindingBuilder {
    id: &'static str,
    module: ModuleId,
    severity: Severity,
    confidence: Confidence,
    claim: String,
    evidence: Vec<Evidence>,
    how_to_verify: String,
    false_positive: String,
    escalate_if: Vec<&'static str>,
}

impl FindingBuilder {
    #[must_use]
    pub fn confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    #[must_use]
    pub fn evidence(mut self, evidence: Evidence) -> Self {
        self.evidence.push(evidence);
        self
    }

    #[must_use]
    pub fn evidence_all(mut self, mut evidence: Vec<Evidence>) -> Self {
        self.evidence.append(&mut evidence);
        self
    }

    #[must_use]
    pub fn how_to_verify(mut self, how: impl Into<String>) -> Self {
        self.how_to_verify = how.into();
        self
    }

    #[must_use]
    pub fn false_positive(mut self, condition: impl Into<String>) -> Self {
        self.false_positive = condition.into();
        self
    }

    #[must_use]
    pub fn escalate_if(mut self, ids: &[&'static str]) -> Self {
        self.escalate_if.extend_from_slice(ids);
        self
    }

    /// Validasi dan hasilkan `Finding`.
    ///
    /// # Errors
    ///
    /// Mengembalikan [`FindingError`] bila salah satu invarian dilanggar.
    pub fn build(self) -> Result<Finding, FindingError> {
        if self.claim.trim().is_empty() {
            return Err(FindingError::EmptyClaim);
        }
        if self.how_to_verify.trim().is_empty() {
            return Err(FindingError::MissingHowToVerify);
        }
        if self.false_positive.trim().is_empty() {
            return Err(FindingError::MissingFalsePositive);
        }
        if !is_valid_id(self.id) {
            return Err(FindingError::MalformedId(self.id.to_string()));
        }
        if !self.id.starts_with(self.module.id_prefix()) {
            return Err(FindingError::IdModuleMismatch {
                id: self.id.to_string(),
                module: self.module,
            });
        }
        if !self.confidence.justified_by(&self.evidence) {
            return Err(FindingError::UnjustifiedConfidence {
                confidence: self.confidence,
                sources: distinct_sources(&self.evidence),
            });
        }

        Ok(Finding {
            id: self.id,
            module: self.module,
            severity: self.severity,
            confidence: self.confidence,
            claim: self.claim.trim().to_string(),
            evidence: self.evidence,
            how_to_verify: self.how_to_verify.trim().to_string(),
            false_positive: self.false_positive.trim().to_string(),
            escalate_if: self.escalate_if,
        })
    }
}

/// `PREFIX-NNN`, prefix huruf besar semua, nomor tiga digit.
fn is_valid_id(id: &str) -> bool {
    let Some((prefix, num)) = id.split_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_uppercase())
        && num.len() == 3
        && num.chars().all(|c| c.is_ascii_digit())
}

/// Hasil menjalankan satu modul.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleReport {
    pub module: ModuleId,
    pub status: ModuleStatus,
    pub findings: Vec<Finding>,
}

impl ModuleReport {
    #[must_use]
    pub fn new(module: ModuleId, status: ModuleStatus, findings: Vec<Finding>) -> Self {
        Self {
            module,
            status,
            findings,
        }
    }

    #[must_use]
    pub fn unavailable(module: ModuleId, reason: impl Into<String>) -> Self {
        Self {
            module,
            status: ModuleStatus::Unavailable {
                reason: reason.into(),
            },
            findings: Vec::new(),
        }
    }

    #[must_use]
    pub fn needs_admin(module: ModuleId, reason: impl Into<String>) -> Self {
        Self {
            module,
            status: ModuleStatus::NeedsAdmin {
                reason: reason.into(),
            },
            findings: Vec::new(),
        }
    }

    /// Modul yang butuh sesi interaktif atau tindakan manusia, bukan privilege.
    ///
    /// Dipisahkan dari [`Self::needs_admin`] supaya laporan tidak menyuruh orang
    /// menjalankan sebagai admin untuk masalah yang tidak ada hubungannya dengan
    /// admin — lihat [`ModuleStatus::NeedsSession`].
    #[must_use]
    pub fn needs_session(module: ModuleId, reason: impl Into<String>) -> Self {
        Self {
            module,
            status: ModuleStatus::NeedsSession {
                reason: reason.into(),
            },
            findings: Vec::new(),
        }
    }
}

/// Hitungan per tingkat keparahan, untuk ringkasan laporan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub critical: usize,
    pub warn: usize,
    pub notice: usize,
    pub info: usize,
}

impl Tally {
    #[must_use]
    pub fn of<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Self {
        let mut t = Self::default();
        for f in findings {
            match f.severity {
                Severity::Critical => t.critical += 1,
                Severity::Warn => t.warn += 1,
                Severity::Notice => t.notice += 1,
                Severity::Info => t.info += 1,
            }
        }
        t
    }

    #[must_use]
    pub const fn total(&self) -> usize {
        self.critical + self.warn + self.notice + self.info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_builder() -> FindingBuilder {
        Finding::builder(
            "BAT-003",
            ModuleId::Battery,
            Severity::Warn,
            "Kapasitas baterai tinggal 93,79% dari desain.",
        )
        .how_to_verify("powercfg /batteryreport, lihat Full Charge Capacity vs Design Capacity")
        .false_positive("kalibrasi BMS melenceng")
    }

    #[test]
    fn rejects_finding_without_how_to_verify() {
        let err = Finding::builder("BAT-003", ModuleId::Battery, Severity::Warn, "x")
            .false_positive("y")
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .build()
            .unwrap_err();
        assert_eq!(err, FindingError::MissingHowToVerify);
    }

    #[test]
    fn rejects_finding_without_false_positive() {
        let err = Finding::builder("BAT-003", ModuleId::Battery, Severity::Warn, "x")
            .how_to_verify("y")
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .build()
            .unwrap_err();
        assert_eq!(err, FindingError::MissingFalsePositive);
    }

    #[test]
    fn rejects_high_confidence_from_single_source() {
        let err = base_builder()
            .confidence(Confidence::High)
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .evidence(Evidence::new("powercfg-xml", "DesignCapacity", "46968"))
            .build()
            .unwrap_err();
        assert_eq!(
            err,
            FindingError::UnjustifiedConfidence {
                confidence: Confidence::High,
                sources: 1
            }
        );
    }

    #[test]
    fn accepts_high_confidence_from_two_sources() {
        let f = base_builder()
            .confidence(Confidence::High)
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .evidence(Evidence::new("smbios", "BiosReleaseDate", "2021-05-21"))
            .build()
            .expect("two distinct sources justify High");
        assert_eq!(f.confidence(), Confidence::High);
    }

    #[test]
    fn rejects_id_from_wrong_module() {
        let err = Finding::builder("KEY-001", ModuleId::Battery, Severity::Warn, "x")
            .how_to_verify("y")
            .false_positive("z")
            .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
            .build()
            .unwrap_err();
        assert_eq!(
            err,
            FindingError::IdModuleMismatch {
                id: "KEY-001".to_string(),
                module: ModuleId::Battery
            }
        );
    }

    #[test]
    fn rejects_malformed_id() {
        for bad in ["BAT-1", "BAT-0001", "bat-001", "BAT001", "BAT"] {
            let err = Finding::builder("BAT-003", ModuleId::Battery, Severity::Warn, "x")
                .how_to_verify("y")
                .false_positive("z")
                .evidence(Evidence::new("a", "b", "c"))
                .build()
                .and_then(|_| {
                    // sanity: the good id above must work, then test the bad one
                    Finding::builder(
                        Box::leak(bad.to_string().into_boxed_str()),
                        ModuleId::Battery,
                        Severity::Warn,
                        "x",
                    )
                    .how_to_verify("y")
                    .false_positive("z")
                    .evidence(Evidence::new("a", "b", "c"))
                    .build()
                })
                .unwrap_err();
            assert!(
                matches!(err, FindingError::MalformedId(_)),
                "{bad:?} should be malformed, got {err:?}"
            );
        }
    }

    #[test]
    fn tally_counts_by_severity() {
        let findings = vec![
            base_builder()
                .evidence(Evidence::new("s", "f", "1"))
                .build()
                .unwrap(),
            Finding::builder("IDN-001", ModuleId::Identity, Severity::Info, "x")
                .how_to_verify("y")
                .false_positive("z")
                .evidence(Evidence::new("smbios", "InstallDate", "2026-08-30"))
                .build()
                .unwrap(),
        ];
        let t = Tally::of(&findings);
        assert_eq!(t.warn, 1);
        assert_eq!(t.info, 1);
        assert_eq!(t.total(), 2);
    }
}
