//! Pembaca riwayat keandalan dari Event Log Windows — **tanpa admin**.
//!
//! # Kenapa ini ada
//!
//! Log `System` bisa dibaca pengguna biasa, dan di dalamnya ada jejak yang
//! tidak pernah muncul di WMI: berapa kali unit mati mendadak, apakah ada
//! error hardware (`WHEA-Logger`), apakah ada error disk, dan apakah log-nya
//! pernah dihapus. Penjual yang mau menyembunyikan riwayat crash bisa
//! menghapus log — tapi **menghapus** log itu sendiri meninggalkan jejak
//! `EventLog` 104.
//!
//! # Yang tidak diklaim
//!
//! Log hanya mencakup selama log itu ada. Kalau Windows baru diinstal, log
//! ikut kosong — dan itu bukan tanda penipuan. Karena itu [``StabilityInfo::oldest_event``]
//! ikut dibaca dan dibandingkan dengan tanggal instal OS, bukan diabaikan.

use std::collections::HashMap;

/// Ringkasan kejadian penting di log `System`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StabilityInfo {
    /// `Microsoft-Windows-Kernel-Power` id 41 — unit mati tanpa shutdown bersih.
    pub kernel_power_41: u32,
    /// `EventLog` id 6008 — shutdown sebelumnya tidak wajar.
    pub eventlog_6008: u32,
    /// `Microsoft-Windows-WHEA-Logger` id 17/18/19 — error hardware.
    pub hardware_errors: u32,
    /// Provider `disk` id 7/51/153 — error baca/tulis disk.
    pub disk_errors: u32,
    /// `EventLog` id 104 — log sistem dihapus.
    pub log_cleared: u32,
    /// Tanggal kejadian terakhir, `YYYY-MM-DD` (lihat catatan tiap field).
    pub latest_kernel_power_41: Option<String>,
    /// Tanggal kejadian terakhir WHEA, `YYYY-MM-DD`.
    pub latest_hardware_error: Option<String>,
    /// Tanggal kejadian terakhir error disk, `YYYY-MM-DD`.
    pub latest_disk_error: Option<String>,
    /// Tanggal log dihapus, `YYYY-MM-DD`.
    pub latest_log_cleared: Option<String>,
    /// Tanggal kejadian tertua yang tersimpan di log `System`.
    pub oldest_event: Option<String>,
    /// Jumlah record yang tersimpan di log `System`.
    pub record_count: Option<u64>,
}

impl StabilityInfo {
    /// Total kejadian mati mendadak.
    ///
    /// Memakai `max`, bukan jumlah: `Kernel-Power 41` dan `EventLog 6008`
    /// biasanya tercatat **berpasangan** untuk satu insiden yang sama
    /// (41 saat boot berikutnya, 6008 menunjuk shutdown sebelumnya). Menjumlahkan
    /// keduanya akan melipatgandakan angka yang tampil di laporan.
    #[must_use]
    pub fn unexpected_shutdowns(&self) -> u32 {
        self.kernel_power_41.max(self.eventlog_6008)
    }

    /// Apakah ada sama sekali kejadian yang perlu dibicarakan.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.unexpected_shutdowns() == 0
            && self.hardware_errors == 0
            && self.disk_errors == 0
            && self.log_cleared == 0
    }
}

fn num<S: std::hash::BuildHasher>(values: &HashMap<String, String, S>, key: &str) -> u32 {
    values
        .get(key)
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn date<S: std::hash::BuildHasher>(
    values: &HashMap<String, String, S>,
    key: &str,
) -> Option<String> {
    values
        .get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Susun [`StabilityInfo`] dari keluaran probe `kunci=nilai`.
///
/// Kunci yang tidak ada dianggap **nol**, bukan error: probe hanya mencetak
/// field yang terisi. Untuk kejadian yang tidak ada, nol adalah jawaban yang
/// benar. Yang membedakan "tidak ada kejadian" dari "log tidak terbaca" adalah
/// [`StabilityInfo::oldest_event`] — kalau itu `None`, modul melaporkan
/// `unavailable`, bukan "bersih".
#[must_use]
pub fn from_probe<S: std::hash::BuildHasher>(values: &HashMap<String, String, S>) -> StabilityInfo {
    StabilityInfo {
        kernel_power_41: num(values, "stb.kp41"),
        eventlog_6008: num(values, "stb.ev6008"),
        hardware_errors: num(values, "stb.whea"),
        disk_errors: num(values, "stb.diskerr"),
        log_cleared: num(values, "stb.log_cleared"),
        latest_kernel_power_41: date(values, "stb.kp41_latest"),
        latest_hardware_error: date(values, "stb.whea_latest"),
        latest_disk_error: date(values, "stb.diskerr_latest"),
        latest_log_cleared: date(values, "stb.log_cleared_latest"),
        oldest_event: date(values, "stb.oldest"),
        record_count: values
            .get("stb.record_count")
            .and_then(|v| v.trim().parse::<u64>().ok()),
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
    fn empty_probe_is_all_zero_and_still_parses() {
        let s = from_probe(&probe(&[]));
        assert_eq!(s.unexpected_shutdowns(), 0);
        assert_eq!(s.hardware_errors, 0);
        assert_eq!(s.disk_errors, 0);
        assert_eq!(s.log_cleared, 0);
        assert_eq!(s.oldest_event, None, "tidak terbaca, bukan nol");
        assert!(s.is_clean());
    }

    #[test]
    fn reads_real_probe_shape() {
        let s = from_probe(&probe(&[
            ("stb.oldest", "2026-08-30"),
            ("stb.record_count", "5132"),
            ("stb.kp41", "3"),
            ("stb.kp41_latest", "2026-11-02"),
            ("stb.ev6008", "3"),
            ("stb.ev6008_latest", "2026-11-02"),
            ("stb.whea", "0"),
            ("stb.diskerr", "2"),
            ("stb.diskerr_latest", "2026-09-01"),
            ("stb.log_cleared", "0"),
        ]));
        assert_eq!(s.oldest_event.as_deref(), Some("2026-08-30"));
        assert_eq!(s.record_count, Some(5132));
        assert_eq!(s.kernel_power_41, 3);
        assert_eq!(s.eventlog_6008, 3);
        assert_eq!(s.disk_errors, 2);
    }

    /// Satu insiden mati mendadak tercatat dua kali (41 dan 6008). Angka yang
    /// dilaporkan harus satu insiden, bukan dua.
    #[test]
    fn paired_events_count_once_not_twice() {
        let s = from_probe(&probe(&[
            ("stb.kp41", "4"),
            ("stb.ev6008", "4"),
            ("stb.oldest", "2026-01-01"),
        ]));
        assert_eq!(
            s.unexpected_shutdowns(),
            4,
            "jangan menjumlahkan dua catatan untuk satu insiden"
        );
    }

    /// Kalau salah satu sumber lebih banyak, ambil yang lebih banyak — jangan
    /// diam-diam memilih yang lebih kecil.
    #[test]
    fn max_is_used_when_the_two_sources_disagree() {
        let s = from_probe(&probe(&[("stb.kp41", "7"), ("stb.ev6008", "2")]));
        assert_eq!(s.unexpected_shutdowns(), 7);
    }

    #[test]
    fn garbage_counts_become_zero_not_nan() {
        let s = from_probe(&probe(&[
            ("stb.kp41", "tiga"),
            ("stb.record_count", "banyak"),
        ]));
        assert_eq!(s.kernel_power_41, 0);
        assert_eq!(s.record_count, None);
    }
}
