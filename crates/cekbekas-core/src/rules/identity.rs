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
}
