//! Pembaca identitas prosesor yang **tidak** butuh hak admin.
//!
//! Sumber: `Win32_Processor` — `Name`, `NumberOfCores`, `NumberOfLogicalProcessors`.
//! Semuanya terbaca pengguna biasa (diverifikasi di mesin referensi:
//! `11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz`, 2 core, 4 thread).
//!
//! # Kenapa hanya identitas, bukan "kesehatan" CPU
//!
//! CPU yang terpasang di laptop modern **disolder** ke mainboard — tidak bisa
//! ditukar tanpa mengganti board. Jadi nama CPU yang tidak cocok dengan seri
//! unit adalah sinyal bahwa **board-nya sudah diganti**, bukan "CPU-nya lambat".
//! Yang bisa diperiksa hanyalah kecocokan nama dengan konfigurasi pabrik;
//! kecepatan, suhu, dan throttle tidak dibaca di sini (butuh stress test).

use std::collections::HashMap;

/// Identitas prosesor yang terbaca tanpa admin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuInfo {
    /// `Win32_Processor.Name` apa adanya, mis. `11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz`.
    pub name: String,
    /// Jumlah core fisik.
    pub cores: Option<u32>,
    /// Jumlah thread logis.
    pub threads: Option<u32>,
    /// `MaxClockSpeed` dalam MHz.
    pub max_clock_mhz: Option<u32>,
}

impl CpuInfo {
    /// Ada nama CPU yang bisa dibandingkan?
    #[must_use]
    pub fn has_name(&self) -> bool {
        !self.name.trim().is_empty()
    }
}

/// Susun [`CpuInfo`] dari keluaran probe `kunci=nilai`.
#[must_use]
pub fn from_probe<S: std::hash::BuildHasher>(values: &HashMap<String, String, S>) -> CpuInfo {
    let get = |key: &str| {
        values
            .get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    CpuInfo {
        name: get("cpu.name").unwrap_or_default(),
        cores: get("cpu.cores").and_then(|v| v.parse().ok()),
        threads: get("cpu.threads").and_then(|v| v.parse().ok()),
        max_clock_mhz: get("cpu.max_clock").and_then(|v| v.parse().ok()),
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
    fn parses_real_machine_cpu() {
        let c = from_probe(&probe(&[
            ("cpu.name", "11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz"),
            ("cpu.cores", "2"),
            ("cpu.threads", "4"),
            ("cpu.max_clock", "2995"),
        ]));
        assert_eq!(c.name, "11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz");
        assert_eq!(c.cores, Some(2));
        assert_eq!(c.threads, Some(4));
        assert_eq!(c.max_clock_mhz, Some(2995));
        assert!(c.has_name());
    }

    #[test]
    fn absent_name_is_empty_not_garbage() {
        let c = from_probe(&probe(&[("cpu.cores", "2")]));
        assert_eq!(c.name, "");
        assert!(!c.has_name());
        assert_eq!(c.cores, Some(2));
    }
}
