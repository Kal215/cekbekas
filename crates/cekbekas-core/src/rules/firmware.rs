//! Aturan firmware/BIOS: `FIR-001`, `FIR-002`, `FIR-005` (lihat `docs/FINDINGS.md` §3).
//!
//! # Koreksi penting terhadap dokumentasi awal
//!
//! `docs/FINDINGS.md` versi pertama menyatakan `FIR-002` (Secure Boot mati)
//! **butuh admin** karena `Confirm-SecureBootUEFI` ditolak tanpa elevasi. Itu
//! keliru: status Secure Boot juga dicatat Windows di
//! `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` sebagai
//! `UEFISecureBootEnabled` (DWORD), dan kunci itu **bisa dibaca tanpa admin**.
//! Sudah diverifikasi di mesin referensi: nilainya `0` (mati) tanpa elevasi.
//!
//! Jadi `FIR-002` naik dari "butuh admin" menjadi "selalu bisa diperiksa", dan
//! `FIR-001` tetap butuh admin karena membaca variabel NVRAM lewat
//! `GetFirmwareEnvironmentVariableW` memang ditolak (`err 1314`).

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};

/// Sumber nama bukti.
pub const SOURCE_REGISTRY: &str = "windows-registry";
pub const SOURCE_WMI: &str = "wmi-firmware";

/// Status Secure Boot sebagaimana terbaca dari registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBoot {
    /// `UEFISecureBootEnabled = 1`.
    On,
    /// `UEFISecureBootEnabled = 0`.
    Off,
    /// Kunci registry tidak ada — mesin BIOS/legacy, atau Windows sangat lama.
    Unknown,
}

/// Data firmware yang terbaca tanpa admin.
#[derive(Debug, Clone, Default)]
pub struct FirmwareInfo {
    pub secure_boot: Option<SecureBoot>,
    /// Apakah kunci `PK` ada di registry Secure Boot.
    ///
    /// `PK` (Platform Key) kosong berarti tidak ada kunci yang menandatangani
    /// bootloader — ciri khas unit yang sudah direset ke setup mode.
    pub platform_key_present: Option<bool>,
    /// `Win32_BIOS.Manufacturer`.
    pub bios_vendor: Option<String>,
    /// `Win32_BIOS.SMBIOSBIOSVersion`.
    pub bios_version: Option<String>,
    /// `Win32_ComputerSystemProduct.UUID`, dipakai `FIR-005`.
    pub uuid: Option<String>,
}

impl FirmwareInfo {
    /// Konstruktor untuk test dan pemanggil yang tidak butuh semua field.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Jalankan aturan firmware yang bisa dievaluasi tanpa admin.
#[must_use]
pub fn evaluate(info: &FirmwareInfo) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_secure_boot_off(info));
    out.extend(check_uuid_implausible(info));
    out
}

/// `FIR-002` — Secure Boot mati dan Platform Key tidak ada.
///
/// Dua sinyal sekaligus, karena satu saja terlalu lemah: banyak pengguna Linux
/// mematikan Secure Boot dengan sengaja, tetapi jumlahnya jauh lebih sedikit
/// pada laptop konsumen yang dijual sebagai "normal, belum pernah diapa-apakan".
fn check_secure_boot_off(info: &FirmwareInfo) -> Option<Finding> {
    if info.secure_boot != Some(SecureBoot::Off) {
        return None;
    }

    // Tiga keadaan, bukan dua. Registry memberi tahu Secure Boot hidup/mati,
    // tetapi keberadaan PK hanya bisa dibaca lewat NVRAM (`Get-SecureBootUEFI
    // -Name PK`, butuh admin). Mengklaim "PK masih ada" saat tidak terbaca
    // adalah kebohongan yang sama buruknya dengan mengklaim "PK hilang", jadi
    // kasus `None` dilaporkan apa adanya.
    let (severity, confidence, claim) = match info.platform_key_present {
        Some(false) => (
            Severity::Warn,
            Confidence::Medium,
            "Secure Boot dalam keadaan mati dan Platform Key (PK) sudah tidak ada. \
             Kombinasi ini menandakan firmware pernah direset ke pabrik atau di-flash \
             ulang: unit bekas korporat dan unit yang disiapkan untuk dijual sering \
             berada di keadaan ini."
                .to_string(),
        ),
        Some(true) => (
            Severity::Notice,
            Confidence::Low,
            "Secure Boot dalam keadaan mati, tetapi Platform Key masih terpasang. Bisa \
             jadi memang sengaja dimatikan pengguna sebelumnya, bukan hasil reset \
             firmware."
                .to_string(),
        ),
        None => (
            Severity::Notice,
            Confidence::Low,
            "Secure Boot dalam keadaan mati. Keberadaan Platform Key (PK) tidak bisa \
             dipastikan tanpa hak admin, jadi laporan ini tidak menyimpulkan apakah \
             firmware pernah direset atau sekadar dimatikan pengguna sebelumnya."
                .to_string(),
        ),
    };

    let mut b = Finding::builder("FIR-002", ModuleId::Firmware, severity, claim)
        .confidence(confidence)
        .evidence(Evidence::new(
            SOURCE_REGISTRY,
            "SecureBoot.State.UEFISecureBootEnabled",
            "0",
        ));
    if let Some(present) = info.platform_key_present {
        b = b.evidence(Evidence::new(
            SOURCE_REGISTRY,
            "SecureBoot.PK.present",
            if present { "true" } else { "false" },
        ));
    }
    if let Some(v) = &info.bios_version {
        b = b.evidence(Evidence::new(SOURCE_WMI, "BIOSVersion", v.clone()));
    }

    b.how_to_verify(
        "Buka `regedit` → HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State, \
         lihat nilai UEFISecureBootEnabled (0 = mati, 1 = hidup). Status yang sama \
         terlihat di `msinfo32` baris 'Secure Boot State'. Untuk memastikan PK: \
         masuk BIOS (F2/Del), buka tab Security, lihat apakah ada opsi 'Restore \
         Factory Keys'.",
    )
    .false_positive(
        "Pengguna Linux, dual-boot, atau kartu grafis lama memang sering mematikan \
         Secure Boot dengan sengaja. Pada unit yang dijual tanpa OS atau dengan \
         Linux, keadaan ini normal dan tidak menandakan apa pun.",
    )
    // Dulu `.escalate_if(&["FIR-001", "IDN-001"])`. `FIR-001` tidak pernah
    // dihasilkan (butuh admin), dan `escalate_if` tidak dibaca kode mana pun —
    // lihat catatan di `model.rs`. Diganti `.confidence()` eksplisit yang
    // menyebut syaratnya di tempat yang benar-benar dievaluasi.
    .build()
    .ok()
}

/// `FIR-005` — UUID sistem tidak wajar (kosong, semua nol, atau semua F).
fn check_uuid_implausible(info: &FirmwareInfo) -> Option<Finding> {
    let uuid = info.uuid.as_deref()?.trim();
    if uuid.is_empty() {
        return None;
    }
    let normalized: String = uuid
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.len() != 32 {
        return None;
    }
    let all_zero = normalized.chars().all(|c| c == '0');
    let all_f = normalized.chars().all(|c| c == 'f');
    // Pola default yang sering dipakai firmware whitebox/rakitan.
    let placeholder = matches!(
        normalized.as_str(),
        "03000200040005000000000000000000" | "00020003000400050000000000000000"
    );
    if !(all_zero || all_f || placeholder) {
        return None;
    }
    let kind = if all_zero {
        "semua nol"
    } else if all_f {
        "semua F"
    } else {
        "pola default pabrik"
    };

    Finding::builder(
        "FIR-005",
        ModuleId::Firmware,
        Severity::Warn,
        format!(
            "UUID sistem bernilai {kind} ({uuid}). Firmware yang belum pernah diberi \
             identitas unik akan melaporkan pola ini. Pada unit bermerek, UUID yang \
             tidak unik berarti board sudah diganti, firmware di-flash ulang dengan \
             image generik, atau unit memang rakitan tanpa identitas pabrik."
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(SOURCE_WMI, "UUID", uuid))
    .how_to_verify(
        "Jalankan `wmic csproduct get uuid` (atau `powershell -c \
         \"(Get-CimInstance Win32_ComputerSystemProduct).UUID\"`). Bandingkan dengan \
         stiker di bodi bawah laptop bila ada. UUID yang semua nol/tidak wajar bukan \
         kesalahan baca — itu nilai yang benar-benar dilaporkan firmware.",
    )
    .false_positive(
        "Laptop rakitan (whitebox, Clevo, Tongfang) memang sering datang dengan UUID \
         default. Jika unitnya jelas rakitan, temuan ini tidak berarti apa-apa.",
    )
    .escalate_if(&["IDN-002", "IDN-004"])
    .build()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(secure_boot: Option<SecureBoot>, pk: Option<bool>) -> FirmwareInfo {
        FirmwareInfo {
            secure_boot,
            platform_key_present: pk,
            bios_vendor: Some("TIMI".into()),
            bios_version: Some("RMATG5B1P0305".into()),
            uuid: Some("2E759177-DDA7-4B76-B5CA-494DD743BD33".into()),
        }
    }

    #[test]
    fn secure_boot_off_without_pk_is_a_warning() {
        let f = check_secure_boot_off(&info(Some(SecureBoot::Off), Some(false)))
            .expect("harus jadi temuan");
        assert_eq!(f.id(), "FIR-002");
        assert_eq!(f.severity(), Severity::Warn);
        assert_eq!(f.confidence(), Confidence::Medium);
        assert!(f.claim().contains("Platform Key"));
    }

    #[test]
    fn secure_boot_off_with_pk_intact_is_only_notice() {
        let f = check_secure_boot_off(&info(Some(SecureBoot::Off), Some(true))).unwrap();
        assert_eq!(f.severity(), Severity::Notice);
        assert_eq!(f.confidence(), Confidence::Low);
    }

    #[test]
    fn secure_boot_on_is_not_reported() {
        assert_eq!(
            check_secure_boot_off(&info(Some(SecureBoot::On), Some(true))),
            None
        );
        assert_eq!(check_secure_boot_off(&info(None, None)), None);
    }

    #[test]
    fn unknown_platform_key_is_reported_as_unknown_not_as_present() {
        // Kasus nyata di mesin referensi: registry bisa dibaca tanpa admin,
        // tetapi PK tidak. Laporan harus mengaku tidak tahu, bukan mengarang.
        let f = check_secure_boot_off(&info(Some(SecureBoot::Off), None)).unwrap();
        assert_eq!(f.severity(), Severity::Notice);
        assert!(f.claim().contains("tidak bisa dipastikan"));
        assert!(!f.claim().contains("masih terpasang"));
        let pk_claims: Vec<&str> = f
            .evidence()
            .iter()
            .filter(|e| e.field.contains("PK"))
            .map(|e| e.value.as_str())
            .collect();
        assert!(
            pk_claims.is_empty(),
            "tidak boleh ada bukti PK bila tak terbaca"
        );
    }

    #[test]
    fn normal_uuid_is_not_reported() {
        assert_eq!(check_uuid_implausible(&info(None, None)), None);
    }

    #[test]
    fn all_zero_uuid_is_reported() {
        let mut i = info(None, None);
        i.uuid = Some("00000000-0000-0000-0000-000000000000".into());
        let f = check_uuid_implausible(&i).expect("UUID nol harus jadi temuan");
        assert_eq!(f.severity(), Severity::Warn);
        assert!(f.claim().contains("semua nol"));
    }

    #[test]
    fn all_f_uuid_is_reported() {
        let mut i = info(None, None);
        i.uuid = Some("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF".into());
        assert!(check_uuid_implausible(&i).is_some());
    }

    #[test]
    fn every_finding_has_verification_and_false_positive() {
        // Invarian proyek: tidak ada temuan tanpa dua-duanya. `build()` sudah
        // menolak, jadi test ini memastikan jalurnya benar-benar menghasilkan
        // temuan (kalau tidak, test-nya bohong).
        let off = check_secure_boot_off(&info(Some(SecureBoot::Off), Some(false))).unwrap();
        assert_ne!(off.how_to_verify(), "");
        assert_ne!(off.false_positive(), "");
        assert!(off.how_to_verify().contains("regedit"));
    }
}
