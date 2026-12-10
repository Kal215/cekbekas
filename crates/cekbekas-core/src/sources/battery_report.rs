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

/// Isi laporan yang kita pedulikan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatteryReport {
    pub batteries: Vec<BatteryInfo>,
    pub usage: Vec<UsageEntry>,
    /// `ReportStartTime` / `ScanTime`, untuk menghitung umur observasi.
    pub scan_time: Option<String>,
}

impl BatteryReport {
    /// Baterai pertama, karena kasus praktis laptop hanya punya satu.
    #[must_use]
    pub fn primary(&self) -> Option<&BatteryInfo> {
        self.batteries.first()
    }
}

/// Gagal mem-parse laporan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Tidak ada blok `<Batteries>` sama sekali.
    MissingBatteriesBlock,
    /// Ada blok baterai tapi tidak ada `<Battery>` di dalamnya.
    NoBatteryEntries,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBatteriesBlock => f.write_str("no <Batteries> block in report"),
            Self::NoBatteryEntries => f.write_str("<Batteries> present but empty"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Parse laporan XML `powercfg`.
///
/// # Errors
///
/// `MissingBatteriesBlock` bila laporan bukan dari mesin dengan baterai,
/// `NoBatteryEntries` bila blok ada tapi kosong.
pub fn parse(xml: &str) -> Result<BatteryReport, ParseError> {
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

    Ok(BatteryReport {
        batteries,
        usage,
        scan_time: text(xml, "ScanTime"),
    })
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
}
