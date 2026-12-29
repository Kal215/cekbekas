//! Pembaca identitas panel layar dari EDID (lewat WMI `WmiMonitorID`).
//!
//! `WmiMonitorID` berisi blok EDID yang di-decode Windows: nama pabrikan,
//! kode produk, nomor seri, dan **tanggal produksi panel** (tahun + minggu).
//! Semuanya terbaca tanpa admin — sudah diverifikasi di mesin referensi
//! (`BOE 09EF`, tahun 2020 minggu 53).
//!
//! # Kenapa tanggal produksi panel penting
//!
//! Panel dibuat sebelum laptop dirakit. Jadi tanggal panel biasanya **lebih
//! tua** dari tanggal BIOS. Panel yang diproduksi *setelah* BIOS unit ini
//! dirilis hampir pasti dipasang belakangan — indikasi layar pernah diganti.
//!
//! Ini bukan bukti kerusakan: layar pecah lalu diganti adalah perbaikan yang
//! sah. Yang dilaporkan hanya fakta tanggalnya, sisanya pembaca yang menilai.
//!
//! # Batas yang diakui
//!
//! - Sebagian panel tidak mengisi tanggal produksi (`YearOfManufacture = 0`).
//!   Itu `None`, bukan tahun nol.
//! - EDID hanya ada untuk monitor yang melaporkan diri lewat WMI. Panel yang
//!   kontrolernya tidak mengisi EDID tidak muncul sama sekali — dan itu
//!   dilaporkan `unavailable`, bukan "tidak ada masalah".

use std::collections::HashMap;

/// Satu panel/display yang aktif.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Monitor {
    /// Tiga huruf kode pabrikan dari EDID (`BOE`, `AUO`, `LGD`, …).
    pub manufacturer: String,
    /// Kode produk EDID (hex, huruf besar).
    pub product_code: String,
    /// Nomor seri panel menurut EDID. Banyak panel mengisi `0` — itu normal.
    pub serial: String,
    /// Tahun produksi panel, bila diisi.
    pub year: Option<u16>,
    /// Minggu produksi (1..=53), bila diisi.
    pub week: Option<u16>,
}

impl Monitor {
    /// Bulan perkiraan produksi panel, dari tahun + minggu.
    ///
    /// Minggu → bulan didekati `((week - 1) / 4) + 1` lalu dijepit ke 1..=12.
    /// Minggu 53 berarti akhir Desember, bukan bulan 13.
    #[must_use]
    pub fn approx_month(&self) -> Option<(i32, u32)> {
        let year = i32::from(self.year?);
        let week = u32::from(self.week.unwrap_or(1));
        if !(1990..=2100).contains(&year) {
            return None;
        }
        let month = (((week.saturating_sub(1)) / 4) + 1).clamp(1, 12);
        Some((year, month))
    }

    /// Label ringkas untuk laporan, mis. `BOE 09EF (2020-W53)`.
    #[must_use]
    pub fn label(&self) -> String {
        let base = format!("{} {}", self.manufacturer, self.product_code);
        match (self.year, self.week) {
            (Some(y), Some(w)) => format!("{base} ({y}-W{w:02})"),
            (Some(y), None) => format!("{base} ({y})"),
            _ => base,
        }
    }
}

/// Data display yang terbaca tanpa admin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayInfo {
    /// Panel aktif, urut sesuai WMI.
    pub monitors: Vec<Monitor>,
    /// Nama adapter grafis yang sedang dipakai Windows (`Win32_VideoController`).
    pub gpu: Option<String>,
}

/// Susun [`DisplayInfo`] dari keluaran probe `kunci=nilai`.
#[must_use]
pub fn from_probe<S: std::hash::BuildHasher>(values: &HashMap<String, String, S>) -> DisplayInfo {
    let mut monitors = Vec::new();
    for n in 0..4u32 {
        let get = |field: &str| {
            values
                .get(&format!("dsp.{n}.{field}"))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(mfr) = get("mfr") else { continue };
        monitors.push(Monitor {
            manufacturer: mfr,
            product_code: get("product").unwrap_or_default(),
            serial: get("serial").unwrap_or_default(),
            year: get("year").and_then(|s| s.parse::<u16>().ok()),
            week: get("week").and_then(|s| s.parse::<u16>().ok()),
        });
    }
    DisplayInfo {
        monitors,
        gpu: values
            .get("gpu.name")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn parses_real_machine_panel() {
        let d = from_probe(&probe(&[
            ("dsp.count", "1"),
            ("dsp.0.mfr", "BOE"),
            ("dsp.0.product", "09EF"),
            ("dsp.0.serial", "0"),
            ("dsp.0.year", "2020"),
            ("dsp.0.week", "53"),
            ("gpu.name", "Intel(R) UHD Graphics"),
        ]));
        assert_eq!(d.monitors.len(), 1);
        let m = &d.monitors[0];
        assert_eq!(m.manufacturer, "BOE");
        assert_eq!(m.product_code, "09EF");
        assert_eq!(m.year, Some(2020));
        assert_eq!(m.week, Some(53));
        // Minggu 53 = Desember, bukan bulan 13.
        assert_eq!(m.approx_month(), Some((2020, 12)));
        assert_eq!(d.gpu.as_deref(), Some("Intel(R) UHD Graphics"));
    }

    #[test]
    fn week_maps_into_month_range() {
        let m = Monitor {
            week: Some(1),
            year: Some(2021),
            ..Monitor::default()
        };
        assert_eq!(m.approx_month(), Some((2021, 1)));
        let m = Monitor {
            week: Some(20),
            year: Some(2021),
            ..Monitor::default()
        };
        let (y, mo) = m.approx_month().unwrap();
        assert_eq!(y, 2021);
        assert!((1..=12).contains(&mo), "bulan harus 1..=12, dapat {mo}");
    }

    #[test]
    fn missing_year_is_none_not_zero() {
        let m = Monitor {
            year: None,
            week: None,
            ..Monitor::default()
        };
        assert_eq!(m.approx_month(), None);
    }

    #[test]
    fn garbage_entries_are_skipped() {
        let d = from_probe(&probe(&[("dsp.0.mfr", ""), ("dsp.1.mfr", "AUO")]));
        assert_eq!(d.monitors.len(), 1);
        assert_eq!(d.monitors[0].manufacturer, "AUO");
    }
}
