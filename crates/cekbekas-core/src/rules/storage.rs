//! Aturan storage yang **tidak** butuh hak admin: `STO-004`, `STO-005`
//! (lihat `docs/FINDINGS.md` §4).
//!
//! # Garis batas yang tegas
//!
//! `STO-001..003` membaca SMART dan **butuh elevasi** — itu tidak berubah.
//! Modul ini hanya menjawab pertanyaan yang bisa dijawab dari identitas drive:
//! *"apakah drive ini salah satu yang dipasang pabrik untuk seri ini?"*
//!
//! Itu pertanyaan yang lebih lemah, dan sengaja tidak dilebih-lebihkan.
//! Jawaban "drive ini bukan konfigurasi pabrik" **bukan** bukti penipuan:
//! pengguna bisa saja mengganti drive sendiri dengan yang lebih baik.
//!
//! # Kenapa tabelnya kecil dan diberi tanggal
//!
//! Tabel konfigurasi pabrik dikurasi manual dari halaman spesifikasi resmi, dan
//! setiap entri mencatat sumbernya. Tabel yang dikarang dari ingatan lebih
//! berbahaya daripada tidak ada tabel sama sekali, karena ia menghasilkan
//! tuduhan yang terdengar meyakinkan. Karena itu:
//!
//! - setiap seri mencantumkan URL sumber dan tanggal kurasi;
//! - seri yang **tidak** ada di tabel tidak menghasilkan temuan apa pun;
//! - kapasitas yang tidak ada di daftar resmi dilaporkan sebagai `Notice`,
//!   bukan `Warn`, karena varian regional memang sering tidak terdokumentasi.
//!
//! # `STO-005` sengaja belum diimplementasikan
//!
//! Klaim "drive kelas rendah di unit premium" butuh data `DRAM`/`MAP` per model
//! yang tidak tersedia dari WMI dan tidak bisa diverifikasi pihak ketiga. Satu
//!-satunya yang bisa dikatakan jujur tentang `SanDisk X600` adalah bahwa ia
//! memakai `nCache 2.0` (SLC cache), **bukan** `DRAM` — dan itu fakta dari
//! datasheet pabrik, bukan hasil pengukuran dari unit ini. Menjadikannya temuan
//! berarti mengklaim lebih dari yang diperiksa.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};
use crate::sources::disk::{Bus, DiskInfo};

/// Sumber nama bukti untuk identitas drive.
pub const SOURCE_DISK: &str = "wmi-diskdrive";

/// Satu konfigurasi pabrik yang terdokumentasi.
///
/// `capacities_gb` berisi kapasitas **pemasaran** (GB desimal), karena itu yang
/// dicetak di halaman spesifikasi dan itu yang dibandingkan dengan
/// [`DiskInfo::size_gb`].
pub struct FactoryConfig {
    /// Pola nama model yang dicocokkan (kapital, sub-string).
    pub model_patterns: &'static [&'static str],
    /// Kapasitas yang dijual pabrik untuk seri ini.
    pub capacities_gb: &'static [u64],
    /// Bus yang ditawarkan pabrik.
    pub buses: &'static [Bus],
}

/// Konfigurasi pabrik untuk satu seri, beserta asal datanya.
pub struct SeriesProfile {
    /// Nama seri yang dicocokkan dengan `Win32_ComputerSystemProduct.Name` /
    /// `Win32_BaseBoard.Product`, kapital.
    pub series_patterns: &'static [&'static str],
    /// Sumber data kurasi — dicetak di bukti supaya bisa diperiksa ulang.
    pub source_url: &'static str,
    /// Tanggal kurasi, `YYYY-MM-DD`.
    pub curated_on: &'static str,
    /// Konfigurasi drive yang dijual pabrik.
    pub config: FactoryConfig,
}

/// Tabel konfigurasi pabrik.
///
/// Hanya berisi seri yang benar-benar sudah diverifikasi dari halaman
/// spesifikasi resmi. Menambah entri tanpa membaca sumbernya akan mengubah
/// tool ini dari "pemeriksa" menjadi "penebak".
pub const FACTORY_TABLE: &[SeriesProfile] = &[SeriesProfile {
    series_patterns: &["TM2039", "REDMIBOOK 15"],
    // Halaman resmi Xiaomi menyebut dua opsi penyimpanan: 256 GB dan 512 GB.
    // Varian India menyebut "256 GB SATA SSD / 512 GB NVMe SSD".
    source_url: "https://www.mi.com/global/product/redmibook-15/specs/",
    curated_on: "2026-12-11",
    config: FactoryConfig {
        // Pabrik memakai drive bermacam merek (SanDisk, Samsung, Lite-On,
        // WD). Yang bisa diperiksa bukan mereknya, melainkan kapasitas dan
        // bus-nya — dua hal yang memang ditetapkan di halaman spesifikasi.
        model_patterns: &[],
        capacities_gb: &[256, 512],
        buses: &[Bus::Sata, Bus::Nvme],
    },
}];

/// Cari profil pabrik untuk sebuah seri.
#[must_use]
pub fn profile_for(series: &str) -> Option<&'static SeriesProfile> {
    let upper = series.to_uppercase();
    FACTORY_TABLE.iter().find(|p| {
        p.series_patterns
            .iter()
            .any(|pat| upper.contains(&pat.to_uppercase()))
    })
}

/// Data yang dibutuhkan aturan storage.
#[derive(Debug, Clone, Default)]
pub struct StorageContext {
    /// Nama seri/model unit, mis. `TM2039` atau `RedmiBook 15`.
    pub series: String,
    /// Drive internal yang terbaca.
    pub disks: Vec<DiskInfo>,
}

/// Jalankan aturan storage yang bisa dievaluasi tanpa admin.
#[must_use]
pub fn evaluate(ctx: &StorageContext) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Hanya drive internal. Drive USB bukan bagian dari konfigurasi pabrik, dan
    // memeriksanya akan menghasilkan temuan tentang flashdisk, bukan laptop.
    let internal: Vec<&DiskInfo> = ctx
        .disks
        .iter()
        .filter(|d| match d.bus {
            None => true,
            Some(bus) => bus.is_internal(),
        })
        .collect();

    if internal.is_empty() {
        return findings;
    }

    let Some(profile) = profile_for(&ctx.series) else {
        // Seri tidak dikenal: diam. Menuduh tanpa tabel pembanding adalah
        // menebak, dan tebakan bukan temuan.
        return findings;
    };

    for disk in internal {
        findings.extend(check_factory_capacity(disk, profile));
    }
    findings
}

/// `STO-004` — kapasitas drive tidak ada di daftar konfigurasi pabrik.
fn check_factory_capacity(disk: &DiskInfo, profile: &SeriesProfile) -> Vec<Finding> {
    let gb = disk.size_gb();
    if gb == 0 {
        return Vec::new();
    }
    let cfg = &profile.config;
    if cfg.capacities_gb.contains(&gb) {
        return Vec::new();
    }

    // Kapasitas yang lebih kecil dari yang terkecil di daftar pabrik adalah
    // pola yang khas unit yang di-refresh penjual dengan drive murah.
    let smallest = cfg.capacities_gb.iter().copied().min().unwrap_or(0);
    let text = if gb < smallest {
        format!(
            "Drive terpasang {gb} GB, sementara seri ini dijual pabrik dengan kapasitas \
             {} GB. Drive yang lebih kecil dari konfigurasi terkecil adalah pola umum unit \
             yang disiapkan ulang untuk dijual dengan komponen murah.",
            cfg.capacities_gb
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" atau ")
        )
    } else {
        format!(
            "Drive terpasang {gb} GB, sementara seri ini dijual pabrik dengan kapasitas \
             {} GB. Kapasitas di luar daftar bisa berarti drive diganti, atau varian \
             regional yang tidak terdokumentasi di halaman resmi.",
            cfg.capacities_gb
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" atau ")
        )
    };

    let f = Finding::builder("STO-004", ModuleId::Storage, Severity::Notice, text)
        .confidence(if gb < smallest {
            Confidence::Medium
        } else {
            Confidence::Low
        })
        .evidence(Evidence::new(SOURCE_DISK, "model", disk.model.clone()))
        .evidence(Evidence::new(SOURCE_DISK, "size_gb", gb.to_string()))
        .evidence(Evidence::new(
            SOURCE_DISK,
            "bus",
            disk.bus.map_or("tidak terbaca", Bus::label).to_string(),
        ))
        .evidence(Evidence::new(
            SOURCE_DISK,
            "factory_capacities_gb",
            cfg.capacities_gb
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ))
        .evidence(Evidence::new("kurasi-pabrik", "source", profile.source_url))
        .evidence(Evidence::new(
            "kurasi-pabrik",
            "curated_on",
            profile.curated_on,
        ))
        .how_to_verify(format!(
            "Buka {} dan cari bagian Storage: kapasitas yang dijual pabrik tertulis di \
             sana. Lalu buka penutup bawah laptop dan lihat label drive: tipe dan \
             kapasitasnya tercetak fisik. Bandingkan juga dengan struk pembelian atau \
             kotak asli bila masih ada. Kalau drive memang diganti sendiri oleh pemilik \
             sebelumnya, itu bukan masalah — tanyakan saja alasannya.",
            profile.source_url
        ))
        .false_positive(
            "Kapasitas bisa berbeda karena varian regional, atau karena pemilik sebelumnya \
             mengganti drive sendiri — penggantian yang sah dan sering kali peningkatan. \
             Temuan ini hanya menyatakan bahwa drive bukan konfigurasi pabrik, bukan bahwa \
             ada yang curang. Kapasitas yang terbaca juga bergantung pada apakah partisi \
             recovery dihitung, jadi selisih kecil (beberapa GB) tidak layak disebut.",
        )
        .build();

    // `build()` hanya gagal kalau field wajib kosong; semua sudah diisi di atas.
    f.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(model: &str, gb: u64, bus: Bus) -> DiskInfo {
        DiskInfo {
            model: model.to_string(),
            size_bytes: gb * 1_000_000_000,
            bus: Some(bus),
            ..DiskInfo::default()
        }
    }

    fn ctx(series: &str, disks: Vec<DiskInfo>) -> StorageContext {
        StorageContext {
            series: series.to_string(),
            disks,
        }
    }

    #[test]
    fn factory_capacity_is_not_flagged() {
        let f = evaluate(&ctx(
            "TM2039",
            vec![disk("Samsung MZVLQ256", 256, Bus::Nvme)],
        ));
        assert_eq!(f.len(), 0, "256 GB NVMe adalah konfigurasi pabrik");
    }

    #[test]
    fn smaller_capacity_is_flagged_with_medium_confidence() {
        let f = evaluate(&ctx(
            "TM2039",
            vec![disk("SanDisk SD9SN8W128G1102", 128, Bus::Sata)],
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id(), "STO-004");
        assert_eq!(f[0].severity(), Severity::Notice);
        // Lebih kecil dari konfigurasi terkecil = pola refresh penjual, jadi
        // keyakinannya lebih tinggi daripada kapasitas yang tak terdokumentasi.
        assert_eq!(f[0].confidence(), Confidence::Medium);
        assert!(f[0].claim().contains("128 GB"), "{}", f[0].claim());
    }

    #[test]
    fn larger_undocumented_capacity_is_low_confidence() {
        // 1 TB tidak ada di daftar pabrik, tapi lebih besar — bisa jadi upgrade
        // sah pemilik sebelumnya. Tidak boleh dituduh sekeras drive murah.
        let f = evaluate(&ctx(
            "TM2039",
            vec![disk("Samsung 990 PRO", 1000, Bus::Nvme)],
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence(), Confidence::Low);
        assert!(f[0].claim().contains("varian regional"), "{}", f[0].claim());
    }

    #[test]
    fn unknown_series_produces_no_findings() {
        // Tanpa tabel pembanding, tidak ada yang bisa dikatakan. Diam lebih
        // baik daripada menebak.
        let f = evaluate(&ctx(
            "ThinkPad X1 Carbon",
            vec![disk("SK hynix", 128, Bus::Nvme)],
        ));
        assert_eq!(f.len(), 0);
    }

    #[test]
    fn usb_drive_is_ignored() {
        let f = evaluate(&ctx("TM2039", vec![disk("Flashdisk Murah", 64, Bus::Usb)]));
        assert_eq!(f.len(), 0, "drive USB bukan konfigurasi pabrik laptop");
    }

    #[test]
    fn unknown_bus_is_still_checked_because_bus_is_not_the_claim() {
        // Bus tidak terbaca (mis. driver RAID) bukan alasan melewatkan drive:
        // yang diklaim adalah kapasitas, dan itu tetap bisa dibaca.
        let d = DiskInfo {
            model: "SanDisk SD9SN8W128G1102".to_string(),
            size_bytes: 128_034_708_480,
            bus: None,
            ..DiskInfo::default()
        };
        let f = evaluate(&ctx("TM2039", vec![d]));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn evidence_names_the_source_and_curation_date() {
        let f = evaluate(&ctx(
            "TM2039",
            vec![disk("SanDisk SD9SN8W128G1102", 128, Bus::Sata)],
        ));
        let ev = f[0].evidence();
        let keys: Vec<&str> = ev.iter().map(|e| e.field).collect();
        assert!(
            keys.contains(&"source"),
            "harus menyebut URL sumber: {keys:?}"
        );
        assert!(
            keys.contains(&"curated_on"),
            "harus menyebut tanggal kurasi: {keys:?}"
        );
    }

    #[test]
    fn every_finding_has_verification_and_false_positive() {
        // Invarian produk: tidak ada temuan tanpa dua field ini.
        let f = evaluate(&ctx(
            "TM2039",
            vec![disk("SanDisk SD9SN8W128G1102", 128, Bus::Sata)],
        ));
        for finding in &f {
            assert_ne!(finding.how_to_verify().len(), 0);
            assert_ne!(finding.false_positive().len(), 0);
        }
    }
}
