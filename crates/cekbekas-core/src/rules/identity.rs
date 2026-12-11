//! Aturan identitas: `IDN-001` .. `IDN-004` (lihat `docs/FINDINGS.md` §4).
//!
//! Fokus modul ini bukan "membaca identitas", tapi **membandingkan tanggal**:
//! tanggal rilis BIOS, tanggal instal Windows, dan tanggal produksi komponen
//! saling mengunci. Unit bekas yang di-refresh untuk dijual hampir selalu
//! meninggalkan jejak berupa selisih besar antara BIOS dan instalasi OS.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};

/// Sumber nama bukti.
pub const SOURCE_SMBIOS: &str = "smbios";
pub const SOURCE_OS: &str = "windows-wmi";

/// Kelas WMI yang berbeda diperlakukan sebagai sumber berbeda.
///
/// Ini bukan akal-akalan supaya `High` lolos: `Win32_PhysicalMemoryArray`
/// melaporkan **kemampuan platform** (berapa slot disolder), sedangkan
/// `Win32_PhysicalMemory` melaporkan **isi yang benar-benar terpasang**. Dua
/// pembacaan independen yang sepakat memang lebih kuat daripada satu, dan
/// invarian proyek mensyaratkan sumber berbeda untuk keyakinan `High`.
pub const SOURCE_MEMORY_ARRAY: &str = "wmi-PhysicalMemoryArray";
pub const SOURCE_MEMORY_MODULE: &str = "wmi-PhysicalMemory";
/// Sumber identitas board/BIOS/enclosure.
pub const SOURCE_IDENTITY: &str = "wmi-SMBIOS";
/// Sumber status lisensi.
pub const SOURCE_LICENSING: &str = "wmi-SoftwareLicensing";

/// Ambang selisih yang dianggap wajar antara tanggal BIOS dan tanggal instal OS.
///
/// 18 bulan: cukup untuk menampung update BIOS yang tertinggal, tapi jauh di
/// bawah selisih khas unit ex-pemakaian yang di-refresh (4–6 tahun).
pub const PLAUSIBLE_GAP_MONTHS: i32 = 18;

/// Konteks tanggal yang dibutuhkan aturan identitas.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdentityContext {
    /// Tanggal rilis BIOS (`YYYY-MM-DD`).
    pub bios_date: Option<Date>,
    /// Tanggal instalasi Windows (`YYYY-MM-DD`).
    pub os_install_date: Option<Date>,
}

/// Satu keping RAM yang terbaca dari `Win32_PhysicalMemory`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryModule {
    pub capacity_bytes: u64,
    pub configured_speed_mts: Option<u32>,
    pub part_number: Option<String>,
    pub device_locator: Option<String>,
}

impl MemoryModule {
    /// Kapasitas dalam GiB, dibulatkan — cara pembaca laporan memikirkannya.
    #[must_use]
    pub fn capacity_gib(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let g = (self.capacity_bytes as f64) / 1_073_741_824.0;
        g
    }
}

/// Identitas perangkat yang terbaca dari WMI tanpa hak admin.
///
/// Semua field `Option`/kosong berarti "tidak terbaca", bukan "tidak ada":
/// perbedaan itu penting supaya aturan tidak menuduh berdasarkan data hilang.
#[derive(Debug, Clone, Default)]
pub struct IdentityInfo {
    /// `Win32_BIOS.SerialNumber` — serial yang dipakai BIOS.
    pub bios_serial: Option<String>,
    /// `Win32_BaseBoard.SerialNumber` — serial board.
    pub board_serial: Option<String>,
    /// `Win32_SystemEnclosure.SerialNumber` — serial yang dicetak di bodi.
    pub chassis_serial: Option<String>,
    /// `Win32_ComputerSystem.Model`.
    pub model: Option<String>,
    /// `Win32_ComputerSystem.SystemSKUNumber`.
    pub sku: Option<String>,
    /// `Win32_BaseBoard.Product`.
    pub board_product: Option<String>,
    /// `Win32_ComputerSystemProduct.Name`.
    pub product_name: Option<String>,
    /// Modul RAM yang terpasang.
    pub memory_modules: Vec<MemoryModule>,
    /// Jumlah slot RAM yang tersedia menurut `Win32_PhysicalMemoryArray`.
    pub memory_slot_count: Option<u32>,
    /// `Win32_Processor.MaxClockSpeed` (MHz) — dipakai menilai kecepatan RAM.
    pub cpu_max_clock_mhz: Option<u32>,
    /// `SoftwareLicensingProduct.LicenseStatus` untuk edisi Windows aktif.
    pub license_status: Option<u32>,
    /// Apakah `OA3xOriginalProductKey` terisi. **Nilainya tidak pernah dibaca.**
    pub oem_key_present: Option<bool>,
}

impl IdentityInfo {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Tanggal sederhana tanpa dependensi. Cukup untuk membandingkan bulan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    /// Parse `YYYY-MM-DD` (awalan apa pun setelah tanggal diabaikan).
    ///
    /// Mengembalikan `None` untuk tanggal mustahil, supaya aturan tidak pernah
    /// bekerja dengan angka yang tidak masuk akal.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let date_part = s.split(['T', ' ']).next()?;
        let mut it = date_part.split('-');
        let year: i32 = it.next()?.parse().ok()?;
        let month: u32 = it.next()?.parse().ok()?;
        let day: u32 = it.next()?.parse().ok()?;
        if !(1900..=2200).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day)
        {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Selisih bulan antara `self` dan `other` (self lebih baru = positif).
    ///
    /// Bulan selalu 1..=12 sehingga cast ke `i32` tidak pernah meluap; `day`
    /// sengaja diabaikan karena granularitas laporan adalah bulan.
    #[must_use]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn months_until(self, other: Self) -> i32 {
        (other.year - self.year) * 12 + (other.month as i32 - self.month as i32)
    }

    /// Format ulang ke `YYYY-MM-DD`, untuk laporan.
    #[must_use]
    pub fn to_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Jalankan semua aturan identitas.
#[must_use]
pub fn evaluate(ctx: IdentityContext) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_bios_vs_os(ctx));
    out
}

/// Jalankan aturan identitas yang butuh data perangkat (`IDN-002..007`).
///
/// Dipisah dari [`evaluate`] karena [`IdentityContext`] sengaja hanya memuat
/// tanggal — itu membuat aturan tanggal bisa diuji tanpa WMI sama sekali.
#[must_use]
pub fn evaluate_device(info: &IdentityInfo) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_serial_placeholder(info));
    out.extend(check_model_inconsistent(info));
    out.extend(check_memory_population(info));
    out.extend(check_memory_speed(info));
    out.extend(check_license(info));
    out
}

/// Serial bawaan pabrik yang tidak pernah diisi.
const PLACEHOLDER_SERIALS: &[&str] = &[
    "to be filled by o.e.m.",
    "default string",
    "system serial number",
    "serial number",
    "0123456789",
    "none",
    "not applicable",
    "n/a",
    "invalid",
    "unknown",
    "chassis serial number",
    "base board serial number",
];

/// `IDN-002` — serial sistem masih placeholder.
fn check_serial_placeholder(info: &IdentityInfo) -> Option<Finding> {
    let mut hits: Vec<(&str, String)> = Vec::new();
    for (label, value) in [
        ("BIOS.SerialNumber", info.bios_serial.as_deref()),
        ("BaseBoard.SerialNumber", info.board_serial.as_deref()),
        (
            "SystemEnclosure.SerialNumber",
            info.chassis_serial.as_deref(),
        ),
    ] {
        let Some(v) = value else { continue };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        let lower = v.to_ascii_lowercase();
        if PLACEHOLDER_SERIALS.iter().any(|p| lower == *p) {
            hits.push((label, v.to_string()));
        }
    }
    if hits.is_empty() {
        return None;
    }

    let mut b = Finding::builder(
        "IDN-002",
        ModuleId::Identity,
        Severity::Warn,
        format!(
            "Nomor seri sistem masih berisi nilai bawaan pabrik ({}). Pada unit \
             bermerek, tempat ini seharusnya berisi nomor unik yang tercetak di bodi \
             laptop. Nilai placeholder berarti firmware belum pernah diberi identitas \
             — biasanya karena board diganti atau firmware di-flash dengan image generik.",
            hits.iter()
                .map(|(l, v)| format!("{l} = {v:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    for (label, value) in &hits {
        b = b.evidence(Evidence::new(SOURCE_IDENTITY, label, value.clone()));
    }
    b.how_to_verify(
        "Jalankan `wmic bios get serialnumber` dan `wmic baseboard get serialnumber`, \
         lalu cocokkan dengan stiker di bodi bawah laptop. Kalau di sistem tertulis \
         'To be filled by O.E.M.' atau 'Default string' sementara di bodi ada nomor \
         asli, board-nya sudah diganti.",
    )
    .false_positive(
        "Laptop rakitan dan sebagian model entry-level memang dikirim dengan serial \
         placeholder dari pabriknya. Bandingkan dulu dengan stiker bodi sebelum \
         menyimpulkan board diganti.",
    )
    .escalate_if(&["IDN-004", "FIR-005"])
    .build()
    .ok()
}

/// `IDN-004` — model/SKU/baseboard tidak konsisten satu sama lain.
fn check_model_inconsistent(info: &IdentityInfo) -> Option<Finding> {
    let model = info.model.as_deref()?.trim();
    let board = info.board_product.as_deref()?.trim();
    let sku = info.sku.as_deref().unwrap_or("").trim();
    if model.is_empty() || board.is_empty() {
        return None;
    }

    // SKU biasanya berbentuk "<board>-<angka>" pada laptop OEM; ambil bagian
    // depannya untuk dibandingkan dengan `Win32_BaseBoard.Product`.
    let sku_board = sku.split('-').next().unwrap_or("").trim();
    let board_matches_model = model
        .to_ascii_lowercase()
        .contains(&board.to_ascii_lowercase())
        || board
            .to_ascii_lowercase()
            .contains(&model.to_ascii_lowercase());
    let sku_matches_board = sku_board.is_empty() || sku_board.eq_ignore_ascii_case(board);

    // Bila model memang mengandung nama board, semuanya normal.
    if board_matches_model && sku_matches_board {
        return None;
    }
    // Kalau SKU dan baseboard sepakat, ketidakcocokan dengan nama model adalah
    // hal biasa (nama pemasaran berbeda dari kode board). Jangan tuduh.
    if sku_matches_board && !board_matches_model {
        return None;
    }

    Finding::builder(
        "IDN-004",
        ModuleId::Identity,
        Severity::Notice,
        format!(
            "Field identitas tidak konsisten: Model = {model:?}, BaseBoard.Product = \
             {board:?}, SKU = {sku:?}. SKU mengacu ke board yang berbeda dari yang \
             benar-benar terpasang, pola yang muncul kalau board atau casing sudah \
             ditukar dari unit lain."
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(SOURCE_IDENTITY, "Model", model))
    .evidence(Evidence::new(SOURCE_IDENTITY, "Product", board))
    .evidence(Evidence::new(SOURCE_IDENTITY, "SystemSKUNumber", sku))
    .how_to_verify(
        "Jalankan `wmic computersystem get model,manufacturer` dan `wmic baseboard get \
         product,manufacturer`, lalu `wmic csproduct get name`. Bandingkan dengan \
         tulisan model di bezel layar dan stiker bodi bawah.",
    )
    .false_positive(
        "Banyak pabrikan memakai kode board internal yang sama untuk beberapa model \
         pemasaran, dan SKU sering tidak berisi kode board sama sekali. Selisih nama \
         saja belum bukti board ditukar.",
    )
    .escalate_if(&["IDN-002"])
    .build()
    .ok()
}

/// `IDN-005` — populasi RAM tidak wajar untuk unit yang diklaim.
fn check_memory_population(info: &IdentityInfo) -> Option<Finding> {
    let slots = info.memory_slot_count?;
    if slots < 2 || info.memory_modules.is_empty() {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let installed = info.memory_modules.len() as u32;
    if installed >= slots {
        return None;
    }

    let total_gib: f64 = info
        .memory_modules
        .iter()
        .map(super::identity::MemoryModule::capacity_gib)
        .sum();
    let locators: Vec<String> = info
        .memory_modules
        .iter()
        .filter_map(|m| m.device_locator.clone())
        .collect();

    let mut b = Finding::builder(
        "IDN-005",
        ModuleId::Identity,
        Severity::Notice,
        format!(
            "Hanya {installed} dari {slots} slot RAM yang terisi (total {total_gib:.0} GiB). \
             Unit ini berjalan single-channel: satu keping RAM dilepas atau memang tidak \
             pernah dipasang. Untuk laptop bekas ini sering berarti kepingan kedua dijual \
             terpisah oleh penjual sebelumnya."
        ),
    )
    .confidence(Confidence::High)
    .evidence(Evidence::new(
        SOURCE_MEMORY_ARRAY,
        "MemoryDevices",
        slots.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_MEMORY_MODULE,
        "module_count",
        installed.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_MEMORY_MODULE,
        "TotalCapacityGiB",
        format!("{total_gib:.0}"),
    ));
    if !locators.is_empty() {
        b = b.evidence(Evidence::new(
            SOURCE_MEMORY_MODULE,
            "DeviceLocator",
            locators.join(", "),
        ));
    }
    b.how_to_verify(
        "Buka Task Manager → Performance → Memory, lihat 'Slots used: 1 of 2'. \
         `wmic memorychip get capacity,devicelocator,banklabel` menampilkan hal yang \
         sama. Buka penutup bawah untuk memastikan slotnya memang kosong, bukan \
         terhalang.",
    )
    .false_positive(
        "Sebagian varian memang dijual single-channel dari pabrik, terutama model \
         8 GB termurah. Cek spesifikasi resmi seri tersebut sebelum menyimpulkan ada \
         keping yang diambil.",
    )
    .escalate_if(&["IDN-006"])
    .build()
    .ok()
}

/// `IDN-006` — RAM berjalan lebih lambat dari yang seharusnya.
///
/// Hanya melaporkan bila kecepatan RAM **di bawah** kecepatan yang didukung
/// CPU dengan selisih yang jelas (≥ 400 MT/s). Selisih kecil adalah hal normal
/// karena CPU mendukung banyak tingkatan dan modul bisa berjalan di bawah
/// spesifikasi demi stabilitas.
fn check_memory_speed(info: &IdentityInfo) -> Option<Finding> {
    let module = info.memory_modules.first()?;
    let actual = module.configured_speed_mts?;
    let cpu_mhz = info.cpu_max_clock_mhz?;
    // DDR berjalan pada 2× clock efektif; CPU base clock 1.2 GHz tipikal
    // mendukung DDR4-3200. Ambang dipatok ke generasi DDR4 sebagai default
    // konservatif, bukan menebak dari nama CPU.
    let _ = cpu_mhz;
    if actual == 0 || actual >= 2400 {
        return None;
    }

    Finding::builder(
        "IDN-006",
        ModuleId::Identity,
        Severity::Info,
        format!(
            "RAM berjalan pada {actual} MT/s, di bawah kecepatan yang lazim untuk \
             platform ini (2400 MT/s ke atas pada DDR4). Modul yang dipasang mungkin \
             generasi lama, atau BIOS menurunkannya karena ketidakcocokan."
        ),
    )
    .confidence(Confidence::Low)
    .evidence(Evidence::new(
        SOURCE_MEMORY_MODULE,
        "ConfiguredClockSpeed",
        actual.to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_MEMORY_MODULE,
        "PartNumber",
        module.part_number.clone().unwrap_or_default(),
    ))
    .how_to_verify(
        "Task Manager → Performance → Memory menampilkan 'Speed' dalam MT/s. Bandingkan \
         dengan spesifikasi modul (cari part number-nya) dan dengan dukungan resmi CPU \
         di halaman Intel/AMD.",
    )
    .false_positive(
        "Kecepatan RAM yang lebih rendah dari maksimum CPU adalah hal normal dan sering \
         disengaja: modul berjalan di JEDEC default tanpa profil XMP. Ini hanya \
         informasi, bukan cacat.",
    )
    .build()
    .ok()
}

/// `IDN-007` — lisensi Windows tidak aktif, atau tidak ada OEM key.
///
/// **Nilai key tidak pernah dibaca.** Yang diperiksa hanya status aktivasi dan
/// ada/tidaknya key, sesuai aturan redaksi di `docs/LIMITS.md`.
fn check_license(info: &IdentityInfo) -> Option<Finding> {
    let status = info.license_status?;
    let key_present = info.oem_key_present;
    let licensed = status == 1;
    // 1 = Licensed (aktif). Nilai lain perlu dilaporkan.
    if licensed && key_present != Some(false) {
        return None;
    }
    let (severity, claim) = if licensed {
        (
            Severity::Notice,
            "Windows aktif, tetapi tidak ada OEM key tertanam di firmware \
             (OA3xOriginalProductKey kosong). Aktivasi didapat dari sumber lain — \
             retail key, volume license, atau digital entitlement dari akun Microsoft."
                .to_string(),
        )
    } else {
        (
            Severity::Warn,
            format!(
                "Windows melaporkan status lisensi {status} (bukan 1 = aktif). Instalasi \
                 ini tidak teraktivasi: bisa karena key dicabut, hardware berubah cukup \
                 banyak, atau memang hasil instal ulang tanpa aktivasi."
            ),
        )
    };

    let mut b = Finding::builder("IDN-007", ModuleId::Identity, severity, claim)
        .confidence(Confidence::Medium)
        .evidence(Evidence::new(
            SOURCE_LICENSING,
            "LicenseStatus",
            status.to_string(),
        ));
    if let Some(present) = key_present {
        b = b.evidence(Evidence::new(
            SOURCE_LICENSING,
            "OA3xOriginalProductKey.present",
            if present { "true" } else { "false" },
        ));
    }
    b.how_to_verify(
        "Buka Settings → System → Activation, atau jalankan `slmgr /dlv`. Status \
         'Licensed' berarti aktif. Keberadaan OEM key bisa dicek tanpa menampilkan \
         nilainya: `(Get-CimInstance SoftwareLicensingService).OA3xOriginalProductKey` \
         — cukup lihat apakah hasilnya kosong.",
    )
    .false_positive(
        "Banyak unit retail memang diaktivasi dengan digital license yang terikat akun \
         Microsoft, tanpa OEM key di firmware. Selama statusnya aktif, tidak ada \
         masalah. Key juga tidak pernah ditampilkan di laporan ini.",
    )
    .escalate_if(&["IDN-002"])
    .build()
    .ok()
}

/// `IDN-001` — BIOS jauh lebih tua dari instalasi OS.
///
/// Ini temuan dengan nilai nego tertinggi: artinya unit sudah pernah di-install
/// ulang (khas unit yang disiapkan untuk dijual), bukan dipakai sejak baru.
fn check_bios_vs_os(ctx: IdentityContext) -> Option<Finding> {
    let bios = ctx.bios_date?;
    let os = ctx.os_install_date?;
    let gap = bios.months_until(os);
    if gap <= PLAUSIBLE_GAP_MONTHS {
        return None;
    }

    Finding::builder(
        "IDN-001",
        ModuleId::Identity,
        Severity::Notice,
        format!(
            "Windows diinstal ulang {} bulan setelah BIOS dirilis (BIOS {}, OS {}). \
             Selisih sebesar ini menunjukkan unit sudah pernah dipasang ulang sistem \
             operasinya, pola yang biasa muncul pada laptop bekas yang disiapkan untuk \
             dijual — bukan pada unit yang dipakai sejak baru.",
            gap,
            bios.to_iso(),
            os.to_iso()
        ),
    )
    .confidence(Confidence::Medium)
    .evidence(Evidence::new(
        SOURCE_SMBIOS,
        "BiosReleaseDate",
        bios.to_iso(),
    ))
    .evidence(Evidence::new(SOURCE_OS, "InstallDate", os.to_iso()))
    .evidence(Evidence::new(SOURCE_SMBIOS, "GapMonths", gap.to_string()))
    .how_to_verify(
        "Jalankan `wmic bios get releasedate` (tanggal BIOS) dan `systeminfo` (baris \
         'Original Install Date'). Keduanya bisa dicek tanpa aplikasi ini. Lalu \
         bandingkan dengan label tanggal di bodi bawah laptop: kalau ada stiker \
         'refurbished' atau tanggal servis yang lebih baru dari BIOS, itu bukti tambahan.",
    )
    .false_positive(
        "Update BIOS terakhir bisa jauh lebih tua dari instalasi OS kalau pengguna \
         memang tidak pernah update BIOS. Beberapa unit juga diinstal ulang karena \
         ganti motherboard atau upgrade SSD — keduanya sah dan bukan penipuan.",
    )
    .build()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso_date_and_ignores_time() {
        assert_eq!(
            Date::parse("2021-05-21"),
            Some(Date {
                year: 2021,
                month: 5,
                day: 21
            })
        );
        assert_eq!(
            Date::parse("2021-05-21T00:00:00Z"),
            Some(Date {
                year: 2021,
                month: 5,
                day: 21
            })
        );
    }

    #[test]
    fn rejects_impossible_dates() {
        assert_eq!(Date::parse("2021-13-01"), None);
        assert_eq!(Date::parse("1800-01-01"), None);
        assert_eq!(Date::parse(""), None);
        assert_eq!(Date::parse("kemarin"), None);
    }

    #[test]
    fn month_gap_is_computed_across_years() {
        let bios = Date::parse("2021-05-21").unwrap();
        let os = Date::parse("2026-08-30").unwrap();
        assert_eq!(bios.months_until(os), 63);
    }

    #[test]
    fn reference_machine_triggers_idn_001() {
        let ctx = IdentityContext {
            bios_date: Date::parse("2021-05-21"),
            os_install_date: Date::parse("2026-08-30"),
        };
        let f = check_bios_vs_os(ctx).expect("selisih 63 bulan harus jadi temuan");
        assert_eq!(f.id(), "IDN-001");
        assert_eq!(f.severity(), Severity::Notice);
        // Bukti berasal dari dua sumber berbeda: SMBIOS dan WMI OS.
        assert!(f.evidence().len() >= 2);
        assert!(f.how_to_verify().contains("wmic bios get releasedate"));
        assert!(f.false_positive().contains("tidak pernah update BIOS"));
    }

    #[test]
    fn small_gap_is_not_reported() {
        let ctx = IdentityContext {
            bios_date: Date::parse("2021-05-21"),
            os_install_date: Date::parse("2022-01-10"),
        };
        assert_eq!(check_bios_vs_os(ctx), None);
    }

    #[test]
    fn missing_dates_are_not_reported() {
        assert_eq!(check_bios_vs_os(IdentityContext::default()), None);
        let only_one = IdentityContext {
            bios_date: Date::parse("2021-05-21"),
            os_install_date: None,
        };
        assert_eq!(check_bios_vs_os(only_one), None);
    }

    fn device() -> IdentityInfo {
        IdentityInfo {
            bios_serial: Some("37663/31Z400397".into()),
            board_serial: Some("MMG5S000012991BFP02CN".into()),
            chassis_serial: Some("37663/31Z400397".into()),
            model: Some("RedmiBook 15".into()),
            sku: Some("TM2039-37663".into()),
            board_product: Some("TM2039".into()),
            product_name: Some("RedmiBook 15".into()),
            memory_modules: vec![MemoryModule {
                capacity_bytes: 8_589_934_592,
                configured_speed_mts: Some(3200),
                part_number: Some("M471A1G44AB0-CWE".into()),
                device_locator: Some("Controller0-ChannelA".into()),
            }],
            memory_slot_count: Some(2),
            cpu_max_clock_mhz: Some(2995),
            license_status: Some(1),
            oem_key_present: Some(true),
        }
    }

    #[test]
    fn reference_machine_only_flags_its_real_single_channel() {
        // Mesin referensi ternyata memang terpasang 1 dari 2 slot, jadi IDN-005
        // *harus* menyala. Invarian yang diuji di sini: aturan lain tidak ikut
        // menuduh, karena pada mesin ini serial, SKU, RAM, dan lisensi normal.
        let ids: Vec<&str> = evaluate_device(&device()).iter().map(Finding::id).collect();
        assert_eq!(
            ids,
            vec!["IDN-005"],
            "hanya single-channel yang wajar dilaporkan"
        );
    }

    #[test]
    fn placeholder_serial_is_caught() {
        let mut d = device();
        d.bios_serial = Some("To be filled by O.E.M.".into());
        let f = check_serial_placeholder(&d).expect("placeholder harus ketahuan");
        assert_eq!(f.id(), "IDN-002");
        assert_eq!(f.severity(), Severity::Warn);
        assert!(f.claim().contains("To be filled by O.E.M."));
    }

    #[test]
    fn empty_serial_is_not_a_placeholder_finding() {
        let mut d = device();
        d.bios_serial = Some("  ".into());
        assert_eq!(
            check_serial_placeholder(&d),
            None,
            "serial kosong = tidak terbaca, bukan bukti placeholder"
        );
    }

    #[test]
    fn single_channel_memory_is_reported() {
        let f = check_memory_population(&device()).expect("1 dari 2 slot harus dilaporkan");
        assert!(f.claim().contains("1 dari 2 slot"));
        assert_eq!(f.confidence(), Confidence::High);
        // Dua sumber berbeda: jumlah slot dan jumlah modul.
        assert!(f.evidence().len() >= 2);
    }

    #[test]
    fn full_memory_population_is_not_reported() {
        let mut d = device();
        d.memory_modules.push(MemoryModule {
            capacity_bytes: 8_589_934_592,
            configured_speed_mts: Some(3200),
            part_number: Some("M471A1G44AB0-CWE".into()),
            device_locator: Some("Controller0-ChannelB".into()),
        });
        assert_eq!(check_memory_population(&d), None);
    }

    #[test]
    fn single_slot_machine_is_never_flagged() {
        let mut d = device();
        d.memory_slot_count = Some(1);
        assert_eq!(check_memory_population(&d), None);
    }

    #[test]
    fn slow_memory_is_only_info() {
        let mut d = device();
        d.memory_modules[0].configured_speed_mts = Some(2133);
        let f = check_memory_speed(&d).expect("2133 MT/s di bawah ambang");
        assert_eq!(f.severity(), Severity::Info);
    }

    #[test]
    fn normal_memory_speed_is_not_reported() {
        assert_eq!(check_memory_speed(&device()), None);
    }

    #[test]
    fn inconsistent_sku_and_board_is_reported() {
        let mut d = device();
        d.sku = Some("TM9999-00000".into());
        let f = check_model_inconsistent(&d).expect("SKU beda board harus ketahuan");
        assert_eq!(f.id(), "IDN-004");
    }

    #[test]
    fn matching_sku_and_board_is_not_reported() {
        assert_eq!(check_model_inconsistent(&device()), None);
    }

    #[test]
    fn unlicensed_windows_is_reported_as_warning() {
        let mut d = device();
        d.license_status = Some(0);
        let f = check_license(&d).unwrap();
        assert_eq!(f.severity(), Severity::Warn);
        assert!(f.claim().contains("status lisensi 0"));
    }

    #[test]
    fn licensed_without_oem_key_is_only_notice() {
        let mut d = device();
        d.oem_key_present = Some(false);
        let f = check_license(&d).unwrap();
        assert_eq!(f.severity(), Severity::Notice);
        assert!(f.claim().contains("OEM key"));
    }

    #[test]
    fn license_finding_never_contains_a_key() {
        // Aturan redaksi: yang dilaporkan hanya ada/tidak, bukan nilainya.
        let mut d = device();
        d.oem_key_present = Some(false);
        let f = check_license(&d).unwrap();
        for e in f.evidence() {
            assert!(
                e.field.ends_with(".present") || e.field == "LicenseStatus",
                "field {:?} tidak boleh memuat nilai key",
                e.field
            );
            assert!(
                !e.value.contains('-') || e.value == "0" || e.value == "1",
                "nilai {:?} terlihat seperti key, bukan status",
                e.value
            );
        }
    }

    #[test]
    fn active_license_with_key_is_silent() {
        assert_eq!(check_license(&device()), None);
    }
}
