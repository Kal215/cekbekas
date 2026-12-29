//! Parser untuk `powercfg /batteryreport /xml`.
//!
//! Fungsi murni: `&str -> BatteryReport`. Tanpa filesystem, tanpa Windows API,
//! sehingga bisa diuji di CI Linux dengan fixture nyata.
//!
//! Kenapa parser sendiri dan bukan crate XML: format laporan ini stabil dan
//! dangkal (satu level, tanpa namespace), sementara dependensi pihak ketiga
//! untuk 40 baris pekerjaan menambah permukaan audit yang tidak perlu.

/// Data satu baterai, apa adanya dari laporan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatteryInfo {
    pub id: Option<String>,
    pub manufacturer: Option<String>,
    pub serial_number: Option<String>,
    /// Tanggal produksi. `None` = tag tidak ada; `Some("")` = tag ada tapi kosong.
    /// Perbedaan ini penting: kosong adalah bukti, tidak ada bukan bukti.
    pub manufacture_date: Option<String>,
    pub chemistry: Option<String>,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub cycle_count: Option<u64>,
}

impl BatteryInfo {
    /// Kesehatan baterai dalam persen, bila kedua angka tersedia dan desain > 0.
    #[must_use]
    pub fn health_percent(&self) -> Option<f64> {
        let design = self.design_capacity_mwh?;
        let full = self.full_charge_capacity_mwh?;
        if design == 0 {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        Some((full as f64) * 100.0 / (design as f64))
    }

    /// Wear level dalam persen (kebalikan kesehatan).
    #[must_use]
    pub fn wear_percent(&self) -> Option<f64> {
        self.health_percent().map(|h| 100.0 - h)
    }
}

/// Satu entri riwayat pemakaian (`<UsageEntry ... />`), hanya field yang dipakai.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageEntry {
    pub timestamp: Option<String>,
    pub charge_capacity: Option<u64>,
    pub full_charge_capacity: Option<u64>,
    pub ac: Option<u8>,
}

/// Satu entri riwayat kapasitas (`<HistoryEntry ... />`).
///
/// Blok `<History>` adalah sumber terbaik untuk pertanyaan "apakah baterai ini
/// pernah diganti?" karena Windows mencatat sendiri flag `BatteryChanged` tiap
/// kali BMS melaporkan pergantian. Ini **bukan** tebakan dari tanggal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Awal jendela pengamatan (`LocalStartDate`, `YYYY-MM-DDTHH:MM:SS`).
    pub start: Option<String>,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub cycle_count: Option<u64>,
    /// `1` bila Windows mencatat baterai diganti pada jendela ini.
    pub battery_changed: bool,
    /// Detik tersambung ke listrik / memakai baterai.
    pub ac_seconds: u64,
    pub dc_seconds: u64,
    /// Energi terpakai dari baterai (mWh); bisa negatif pada entri sintetis.
    pub dc_energy_mwh: Option<i64>,
}

impl HistoryEntry {
    /// Tanggal saja (`YYYY-MM-DD`) dari `start`, untuk perbandingan.
    #[must_use]
    pub fn start_date(&self) -> Option<&str> {
        let s = self.start.as_deref()?;
        Some(s.split('T').next().unwrap_or(s))
    }
}

/// Info sistem di kepala laporan (`<SystemInformation>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
    pub manufacturer: Option<String>,
    pub product_name: Option<String>,
    /// Tanggal BIOS dalam `MM/DD/YYYY`, apa adanya dari Windows.
    pub bios_date: Option<String>,
    pub bios_version: Option<String>,
    pub platform_role: Option<String>,
}

/// Satu sesi pemakaian baterai yang **terukur** (`<Drain ... />`).
///
/// Ini satu-satunya data di laporan `powercfg` yang berasal dari pengukuran
/// nyata, bukan proyeksi. `RuntimeEstimates` hanya mengalikan kapasitas dengan
/// asumsi beban, sehingga tidak bisa dipakai membuktikan apa pun.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drain {
    pub start: Option<String>,
    pub end: Option<String>,
    pub start_charge_mwh: Option<u64>,
    pub end_charge_mwh: Option<u64>,
}

/// Isi laporan yang kita pedulikan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatteryReport {
    pub batteries: Vec<BatteryInfo>,
    pub usage: Vec<UsageEntry>,
    pub history: Vec<HistoryEntry>,
    pub drains: Vec<Drain>,
    pub system: SystemInfo,
    /// `ScanTime`, untuk menghitung umur observasi.
    pub scan_time: Option<String>,
}

impl BatteryReport {
    /// Baterai pertama, karena kasus praktis laptop hanya punya satu.
    #[must_use]
    pub fn primary(&self) -> Option<&BatteryInfo> {
        self.batteries.first()
    }

    /// Apakah Windows sendiri mencatat pergantian baterai.
    ///
    /// Ini bukti terkuat yang tersedia tanpa membuka laptop: nilainya ditulis
    /// firmware/BMS lewat Windows, bukan dihitung oleh alat ini.
    #[must_use]
    pub fn battery_changed_entries(&self) -> Vec<&HistoryEntry> {
        self.history.iter().filter(|h| h.battery_changed).collect()
    }

    /// Rentang `full_charge_capacity` sepanjang riwayat, bila ada ≥2 nilai.
    #[must_use]
    pub fn capacity_swing_mwh(&self) -> Option<(u64, u64)> {
        let mut vals: Vec<u64> = self
            .history
            .iter()
            .filter_map(|h| h.full_charge_capacity_mwh)
            .collect();
        if vals.len() < 2 {
            return None;
        }
        vals.sort_unstable();
        Some((*vals.first()?, *vals.last()?))
    }
}

/// Gagal mem-parse laporan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Isinya bukan laporan `powercfg` sama sekali (sampah, biner, file lain).
    ///
    /// Dibedakan dari [`ParseError::MissingBatteriesBlock`] karena artinya beda
    /// bagi pemakai: `NotABatteryReport` = file yang salah, `MissingBatteriesBlock`
    /// = file yang benar tapi mesinnya tidak punya baterai.
    NotABatteryReport,
    /// Tidak ada blok `<Batteries>` sama sekali.
    MissingBatteriesBlock,
    /// Ada blok baterai tapi tidak ada `<Battery>` di dalamnya.
    NoBatteryEntries,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotABatteryReport => f.write_str(
                "ini bukan laporan `powercfg /batteryreport /xml`: tidak ada \
                 elemen <BatteryReport> atau <Batteries> di dalamnya",
            ),
            Self::MissingBatteriesBlock => f.write_str("no <Batteries> block in report"),
            Self::NoBatteryEntries => f.write_str("<Batteries> present but empty"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Apakah teks ini kelihatan seperti laporan `powercfg /batteryreport /xml`.
///
/// Sengaja longgar (cukup salah satu penanda ada), supaya XML uji minimal yang
/// cuma berisi `<Batteries>...</Batteries>` tetap lolos dan hanya file yang
/// benar-benar tidak berhubungan yang ditolak.
fn looks_like_battery_report(xml: &str) -> bool {
    xml.contains("<BatteryReport") || xml.contains("<Batteries")
}

/// Parse laporan XML `powercfg`.
///
/// # Errors
///
/// `MissingBatteriesBlock` bila laporan bukan dari mesin dengan baterai,
/// `NoBatteryEntries` bila blok ada tapi kosong.
pub fn parse(xml: &str) -> Result<BatteryReport, ParseError> {
    if !looks_like_battery_report(xml) {
        return Err(ParseError::NotABatteryReport);
    }
    let batteries_block = block_of(xml, "Batteries").ok_or(ParseError::MissingBatteriesBlock)?;

    let mut batteries = Vec::new();
    for chunk in split_all(batteries_block, "Battery") {
        let mut info = BatteryInfo {
            id: text(chunk, "Id"),
            manufacturer: text(chunk, "Manufacturer"),
            serial_number: text(chunk, "SerialNumber"),
            manufacture_date: text(chunk, "ManufactureDate"),
            chemistry: text(chunk, "Chemistry"),
            design_capacity_mwh: number(chunk, "DesignCapacity"),
            full_charge_capacity_mwh: number(chunk, "FullChargeCapacity"),
            cycle_count: number(chunk, "CycleCount"),
        };
        // Elemen <Battery> luar membungkus semuanya; kalau tidak ada field sama
        // sekali, ini bukan entri baterai yang sah.
        if info == BatteryInfo::default() {
            continue;
        }
        info.manufacture_date = info.manufacture_date.map(|s| s.trim().to_string());
        batteries.push(info);
    }

    if batteries.is_empty() {
        return Err(ParseError::NoBatteryEntries);
    }

    let usage = block_of(xml, "RecentUsage")
        .map(parse_usage_entries)
        .unwrap_or_default();

    let history = block_of(xml, "History")
        .map(parse_history_entries)
        .unwrap_or_default();

    let system = block_of(xml, "SystemInformation")
        .map(parse_system_info)
        .unwrap_or_default();

    let drains = block_of(xml, "EnergyDrains")
        .map(parse_drains)
        .unwrap_or_default();

    Ok(BatteryReport {
        batteries,
        usage,
        history,
        drains,
        system,
        scan_time: text(xml, "ScanTime"),
    })
}

fn parse_drains(block: &str) -> Vec<Drain> {
    let mut out = Vec::new();
    for raw in block.split("<Drain").skip(1) {
        let tag = raw.split("/>").next().unwrap_or_default();
        let d = Drain {
            start: attr(tag, "LocalStartTimestamp").or_else(|| attr(tag, "StartTimestamp")),
            end: attr(tag, "LocalEndTimestamp").or_else(|| attr(tag, "EndTimestamp")),
            start_charge_mwh: attr(tag, "StartChargeCapacity").and_then(|v| v.parse().ok()),
            end_charge_mwh: attr(tag, "EndChargeCapacity").and_then(|v| v.parse().ok()),
        };
        if d.start.is_some() && d.end.is_some() {
            out.push(d);
        }
    }
    out
}

fn parse_system_info(block: &str) -> SystemInfo {
    SystemInfo {
        manufacturer: text(block, "SystemManufacturer"),
        product_name: text(block, "SystemProductName"),
        bios_date: text(block, "BIOSDate"),
        bios_version: text(block, "BIOSVersion"),
        platform_role: text(block, "PlatformRole"),
    }
}

fn parse_history_entries(block: &str) -> Vec<HistoryEntry> {
    let mut out = Vec::new();
    for raw in block.split("<HistoryEntry").skip(1) {
        let tag = raw.split("/>").next().unwrap_or_default();
        let mut e = HistoryEntry {
            start: attr(tag, "LocalStartDate"),
            design_capacity_mwh: attr(tag, "DesignCapacity").and_then(|v| v.parse().ok()),
            full_charge_capacity_mwh: attr(tag, "FullChargeCapacity").and_then(|v| v.parse().ok()),
            cycle_count: attr(tag, "CycleCount").and_then(|v| v.parse().ok()),
            battery_changed: attr(tag, "BatteryChanged").as_deref() == Some("1"),
            ac_seconds: attr(tag, "ActiveAcTime")
                .and_then(|v| parse_iso8601_duration(&v))
                .unwrap_or(0),
            dc_seconds: attr(tag, "ActiveDcTime")
                .and_then(|v| parse_iso8601_duration(&v))
                .unwrap_or(0),
            dc_energy_mwh: attr(tag, "ActiveDcEnergy").and_then(|v| v.parse().ok()),
        };
        if e.start.is_none() {
            e.start = attr(tag, "StartDate");
        }
        if e.start.is_some() {
            out.push(e);
        }
    }
    out
}

/// Parse durasi ISO 8601 gaya `PT1H57M18S` / `P6DT20H48M23S` menjadi detik.
///
/// Hanya bentuk yang benar-benar dipakai `powercfg` yang didukung: `P[nD]`
/// lalu `T[nH][nM][nS]`. Mengembalikan `None` untuk bentuk lain supaya data
/// aneh tidak diam-diam menjadi nol.
#[must_use]
pub fn parse_iso8601_duration(s: &str) -> Option<u64> {
    let rest = s.strip_prefix('P')?;
    let (days, rest) = match rest.split_once('T') {
        Some((d, t)) => (d, t),
        None => (rest, ""),
    };
    let mut total: u64 = 0;
    let mut components = 0usize;
    if !days.is_empty() {
        total += days.strip_suffix('D')?.parse::<u64>().ok()? * 86_400;
        components += 1;
    }
    // Bagian waktu: H, M, S berurutan, masing-masing opsional.
    let mut buf = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            buf.push(ch);
        } else {
            let n: u64 = buf.parse().ok()?;
            buf.clear();
            total += match ch {
                'H' => n * 3600,
                'M' => n * 60,
                'S' => n,
                _ => return None,
            };
            components += 1;
        }
    }
    if !buf.is_empty() {
        return None;
    }
    // `P` atau `PT` tanpa komponen bukan durasi yang sah.
    if components == 0 {
        return None;
    }
    Some(total)
}

fn parse_usage_entries(block: &str) -> Vec<UsageEntry> {
    let mut out = Vec::new();
    for raw in block.split("<UsageEntry").skip(1) {
        let tag = raw.split('>').next().unwrap_or_default();
        let mut e = UsageEntry::default();
        for (key, slot) in [
            ("Timestamp", 0u8),
            ("ChargeCapacity", 1),
            ("FullChargeCapacity", 2),
            ("Ac", 3),
        ] {
            let Some(v) = attr(tag, key) else { continue };
            match slot {
                0 => e.timestamp = Some(v),
                1 => e.charge_capacity = v.parse().ok(),
                2 => e.full_charge_capacity = v.parse().ok(),
                _ => e.ac = v.parse().ok(),
            }
        }
        if e.timestamp.is_some() {
            out.push(e);
        }
    }
    out
}

/// Ambil isi elemen `<name>...</name>` pertama.
fn block_of<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// Semua isi `<name>...</name>` di dalam `xml`.
fn split_all<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let start = s + open.len();
        let Some(e) = rest[start..].find(&close) else {
            break;
        };
        out.push(&rest[start..start + e]);
        rest = &rest[start + e + close.len()..];
    }
    out
}

/// Isi teks elemen `<name>`; `Some("")` bila elemen ada tapi kosong.
fn text(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

/// Isi elemen `<name>` sebagai angka; `None` bila kosong atau bukan angka.
fn number(xml: &str, name: &str) -> Option<u64> {
    text(xml, name).and_then(|s| s.parse().ok())
}

/// Nilai atribut `key="value"`.
fn attr(tag: &str, key: &str) -> Option<String> {
    let pat = format!("{key}=\"");
    let start = tag.find(&pat)? + pat.len();
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = include_str!("../../../../fixtures/battery-report.xml");

    #[test]
    fn parses_real_machine_fixture() {
        let r = parse(REAL).expect("fixture harus terparse");
        let b = r.primary().expect("harus ada satu baterai");

        assert_eq!(b.id.as_deref(), Some("A9"));
        assert_eq!(b.manufacturer.as_deref(), Some("TIMI"));
        assert_eq!(b.serial_number.as_deref(), Some("REDACTED"));
        assert_eq!(b.chemistry.as_deref(), Some("SUNW"));
        assert_eq!(b.design_capacity_mwh, Some(46_968));
        assert_eq!(b.full_charge_capacity_mwh, Some(44_050));
        assert_eq!(b.cycle_count, Some(1));
    }

    #[test]
    fn distinguishes_empty_manufacture_date_from_absent() {
        let r = parse(REAL).unwrap();
        let b = r.primary().unwrap();
        // Tag ADA tapi kosong -> Some(""), bukan None. Ini yang dipakai BAT-002.
        assert_eq!(b.manufacture_date.as_deref(), Some(""));
    }

    #[test]
    fn computes_health_from_real_numbers() {
        let r = parse(REAL).unwrap();
        let b = r.primary().unwrap();
        let health = b.health_percent().expect("harus terhitung");
        assert!((health - 93.79).abs() < 0.01, "health = {health}");
        let wear = b.wear_percent().unwrap();
        assert!((wear - 6.21).abs() < 0.01, "wear = {wear}");
    }

    #[test]
    fn missing_block_is_an_error_not_a_zero() {
        let err = parse("<BatteryReport></BatteryReport>").unwrap_err();
        assert_eq!(err, ParseError::MissingBatteriesBlock);
    }

    #[test]
    fn absent_optional_fields_stay_none() {
        let xml = "<Batteries><Battery><Id>X</Id>\
                   <DesignCapacity>1000</DesignCapacity></Battery></Batteries>";
        let r = parse(xml).unwrap();
        let b = r.primary().unwrap();
        assert_eq!(b.manufacture_date, None);
        assert_eq!(b.cycle_count, None);
        assert_eq!(b.full_charge_capacity_mwh, None);
        assert_eq!(
            b.health_percent(),
            None,
            "tanpa full charge, kesehatan tak ada"
        );
    }

    #[test]
    fn parses_usage_entries() {
        let r = parse(REAL).unwrap();
        assert!(!r.usage.is_empty(), "fixture punya RecentUsage");
        assert!(r.usage[0].full_charge_capacity.is_some());
    }

    #[test]
    fn zero_design_capacity_does_not_divide_by_zero() {
        let xml = "<Batteries><Battery><Id>X</Id><DesignCapacity>0</DesignCapacity>\
                   <FullChargeCapacity>10</FullChargeCapacity></Battery></Batteries>";
        let b = parse(xml).unwrap().batteries[0].clone();
        assert_eq!(b.health_percent(), None);
    }

    #[test]
    fn parses_history_entries_from_real_fixture() {
        let r = parse(REAL).unwrap();
        assert_eq!(r.history.len(), 30, "fixture punya 30 HistoryEntry");
        let first = &r.history[0];
        assert_eq!(first.start_date(), Some("2026-06-17"));
        assert_eq!(first.design_capacity_mwh, Some(46_968));
        assert_eq!(first.full_charge_capacity_mwh, Some(45_615));
        assert_eq!(first.cycle_count, Some(1));
        assert!(!first.battery_changed);
    }

    #[test]
    fn no_battery_changed_flag_in_reference_fixture() {
        let r = parse(REAL).unwrap();
        assert!(
            r.battery_changed_entries().is_empty(),
            "Windows tidak pernah mencatat pergantian pada mesin referensi — \
             ini justru bukti bahwa flag ini tidak asal menyala"
        );
    }

    #[test]
    fn capacity_swing_spans_recorded_history() {
        let r = parse(REAL).unwrap();
        let (lo, hi) = r.capacity_swing_mwh().expect("30 entri, harus ada rentang");
        assert_eq!((lo, hi), (43_293, 46_269));
    }

    #[test]
    fn parses_dc_time_from_history() {
        let r = parse(REAL).unwrap();
        let e = r
            .history
            .iter()
            .find(|h| h.start_date() == Some("2026-08-30"))
            .expect("ada entri 2026-08-30");
        assert_eq!(e.dc_seconds, 7 * 3600 + 26 * 60 + 3);
        assert_eq!(e.ac_seconds, 7 * 86_400 + 19 * 3600 + 55 * 60 + 17);
    }

    #[test]
    fn parses_system_information_block() {
        let r = parse(REAL).unwrap();
        assert_eq!(r.system.manufacturer.as_deref(), Some("TIMI"));
        assert_eq!(r.system.product_name.as_deref(), Some("RedmiBook 15"));
        assert_eq!(r.system.bios_date.as_deref(), Some("05/21/2021"));
        assert_eq!(r.system.bios_version.as_deref(), Some("RMATG5B1P0305"));
        assert_eq!(r.system.platform_role.as_deref(), Some("Mobile"));
    }

    #[test]
    fn iso_duration_parser_handles_powercfg_shapes() {
        assert_eq!(parse_iso8601_duration("PT0S"), Some(0));
        assert_eq!(parse_iso8601_duration("PT23S"), Some(23));
        assert_eq!(parse_iso8601_duration("PT1H57M18S"), Some(7038));
        assert_eq!(parse_iso8601_duration("P6DT20H48M23S"), Some(593_303));
        assert_eq!(parse_iso8601_duration("P7DT19H55M17S"), Some(676_517));
    }

    #[test]
    fn iso_duration_parser_rejects_garbage() {
        assert_eq!(parse_iso8601_duration(""), None);
        assert_eq!(parse_iso8601_duration("23S"), None, "tanpa prefiks P");
        assert_eq!(parse_iso8601_duration("PT"), None, "kosong setelah T");
        assert_eq!(parse_iso8601_duration("PT5X"), None, "satuan tidak dikenal");
        assert_eq!(parse_iso8601_duration("PT5"), None, "angka tanpa satuan");
    }

    #[test]
    fn report_without_history_is_not_an_error() {
        let xml = "<Batteries><Battery><Id>X</Id>\
                   <DesignCapacity>1000</DesignCapacity></Battery></Batteries>";
        let r = parse(xml).unwrap();
        assert_eq!(r.history.len(), 0);
        assert_eq!(r.capacity_swing_mwh(), None);
        assert_eq!(r.battery_changed_entries().len(), 0);
    }

    #[test]
    fn parses_energy_drains_as_measured_sessions() {
        let r = parse(REAL).unwrap();
        assert!(!r.drains.is_empty(), "fixture punya <EnergyDrains>");
        let d = r
            .drains
            .iter()
            .find(|d| {
                let (Some(a), Some(b)) = (d.start_charge_mwh.as_ref(), d.end_charge_mwh.as_ref())
                else {
                    return false;
                };
                *a > *b
            })
            .expect("harus ada sesi yang benar-benar turun");
        assert!(d.start.as_deref().unwrap().contains('T'));
        assert!(d.end.as_deref().unwrap().contains('T'));
    }
    #[test]
    fn garbage_is_not_a_battery_report() {
        // Bukan XML sama sekali, XML tanpa penanda, dan teks biasa. Semua harus
        // kena `NotABatteryReport`, bukan `MissingBatteriesBlock` — yang penting
        // karena CLI memetakan yang pertama ke exit 2 dan yang kedua ke laporan.
        for bad in ["", "ini bukan xml", "<html><body>hai</body></html>", "{}"] {
            assert_eq!(
                parse(bad).unwrap_err(),
                ParseError::NotABatteryReport,
                "input: {bad:?}"
            );
        }
        // Root ada tapi tanpa blok baterai = laporan sah dari mesin tanpa
        // baterai; ini harus tetap `MissingBatteriesBlock`.
        assert_eq!(
            parse("<BatteryReport></BatteryReport>").unwrap_err(),
            ParseError::MissingBatteriesBlock
        );
    }
}
