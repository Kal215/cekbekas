//! Pembaca identitas drive yang **tidak** butuh hak admin.
//!
//! # Kenapa ini terpisah dari SMART
//!
//! `docs/FINDINGS.md` §4 mencatat bahwa kesehatan drive (`STO-001..003`) butuh
//! elevasi: `Get-StorageReliabilityCounter` mengembalikan `PermissionDenied` dan
//! `\\.\PhysicalDrive0` tidak bisa dibuka tanpa admin. Yang **tidak** butuh
//! admin adalah identitas drive — model, kapasitas, bus, dan firmware — karena
//! semuanya tersedia lewat `Win32_DiskDrive` dan `MSFT_PhysicalDisk`.
//!
//! Pemisahan ini bukan detail teknis: ia menentukan apa yang boleh dijanjikan
//! tool. "Saya bisa memeriksa apakah drive ini diganti" adalah klaim yang bisa
//! ditepati tanpa admin. "Saya bisa memeriksa apakah drive ini sekarat" tidak.
//!
//! # Kenapa `IDE` tidak berarti IDE
//!
//! Field `Win32_DiskDrive.InterfaceType` melaporkan nilai `IDE` untuk hampir semua
//! drive modern, termasuk `NVMe` dan `SATA`. Itu sisa dari era driver `atapi`. Karena itu
//! bus yang sebenarnya dibaca dari field `BusType` milik `MSFT_PhysicalDisk`
//! (11 = `SATA`, 17 = `NVMe`), dan `InterfaceType` hanya dipakai sebagai cadangan bila
//! namespace Storage tidak bisa diakses.

/// Bus tempat drive terpasang, sebagaimana dilaporkan
/// `MSFT_PhysicalDisk.BusType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    /// `BusType = 11`, atau `InterfaceType = "SATA"`.
    Sata,
    /// `BusType = 17`.
    Nvme,
    /// `BusType = 8` — hampir selalu HDD, bukan SSD.
    Usb,
    /// Bus lain yang tidak dikenali (RAID, SCSI, SD, …).
    Other,
}

impl Bus {
    /// Terjemahkan `MSFT_PhysicalDisk.BusType` ke [`Bus`].
    ///
    /// Angka yang dipakai adalah nilai enum `BusType` milik `MSFT_PhysicalDisk` yang
    /// stabil sejak Windows 8. Nilai yang tidak dikenal jatuh ke [`Bus::Other`]
    /// alih-alih ditebak, karena menebak bus berarti menebak apakah drive ini
    /// `NVMe` atau `SATA` — dan itu justru yang mau diperiksa.
    #[must_use]
    pub fn from_bus_type(code: u32) -> Self {
        match code {
            8 => Self::Usb,
            11 => Self::Sata,
            17 => Self::Nvme,
            _ => Self::Other,
        }
    }

    /// Nama yang dipakai di laporan.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Sata => "SATA",
            Self::Nvme => "NVMe",
            Self::Usb => "USB",
            Self::Other => "lain",
        }
    }

    /// Apakah bus ini bisa dipakai sebagai drive internal.
    ///
    /// USB diperlakukan **tidak** internal: unit yang sistem operasinya jalan
    /// dari flashdisk adalah hal lain sama sekali, dan mencampurnya ke
    /// pemeriksaan konfigurasi pabrik akan menghasilkan kesimpulan yang salah.
    #[must_use]
    pub fn is_internal(self) -> bool {
        matches!(self, Self::Sata | Self::Nvme)
    }
}

/// Identitas satu drive fisik.
#[derive(Debug, Clone, Default)]
pub struct DiskInfo {
    /// `Win32_DiskDrive.Model`, mis. `SanDisk SD9SN8W128G1102`.
    pub model: String,
    /// Kapasitas dalam byte (desimal, bukan GiB).
    pub size_bytes: u64,
    /// Bus tempat drive terpasang.
    pub bus: Option<Bus>,
    /// `Win32_DiskDrive.FirmwareRevision`, bila dilaporkan.
    pub firmware: String,
    /// `Win32_DiskDrive.PNPDeviceID` — dipakai membedakan unit, bukan model.
    ///
    /// Tidak dicetak di laporan; hanya ikut sidik isi saat identitas diminta.
    pub pnp_id: String,
}

impl DiskInfo {
    /// Kapasitas dibulatkan ke GB desimal, satuan yang dipakai pemasaran.
    ///
    /// Sengaja **bukan** GiB: pabrikan dan penjual menyebut "256 GB" untuk drive
    /// yang di Windows terbaca 238 GiB. Membandingkan angka pemasaran dengan
    /// angka GiB akan membuat setiap unit terlihat "kurang kapasitas".
    #[must_use]
    pub fn size_gb(&self) -> u64 {
        // Pembagian bilangan bulat, bukan float: 128.034.708.480 / 1e9 = 128,
        // dan tidak ada alasan memperkenalkan pecahan di sini.
        self.size_bytes / 1_000_000_000
    }
}

/// Pisahkan keluaran `key=value` dari probe menjadi daftar drive.
///
/// Probe mencetak blok berulang dengan awalan `disk.<N>.`. Fungsi ini menerima
/// peta datar dan mengembalikan drive yang field wajibnya (`model`) terisi;
/// blok tanpa model diabaikan karena tidak bisa dipakai mengambil kesimpulan
/// apa pun.
#[must_use]
pub fn disks_from_probe<S: std::hash::BuildHasher>(
    values: &std::collections::HashMap<String, String, S>,
) -> Vec<DiskInfo> {
    let mut out = Vec::new();
    for n in 0..8u32 {
        let key = |field: &str| values.get(&format!("disk.{n}.{field}")).cloned();
        let Some(model) = key("model").filter(|m| !m.trim().is_empty()) else {
            continue;
        };
        let size_bytes = key("size_bytes")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let bus = key("bus_type")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(Bus::from_bus_type);
        out.push(DiskInfo {
            model: model.trim().to_string(),
            size_bytes,
            bus,
            firmware: key("firmware").unwrap_or_default().trim().to_string(),
            pnp_id: key("pnp").unwrap_or_default().trim().to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn probe(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn parses_real_probe_shape_with_dot_after_disk() {
        // Bentuk persis yang dicetak probe: `disk.<N>.<field>`, titik setelah
        // "disk". Versi pertama parser memakai `disk<N>.` dan karena itu
        // membaca nol drive tanpa satu pun error — laporan hanya berkata
        // "identitas drive tidak terbaca" padahal probe-nya baik-baik saja.
        let d = disks_from_probe(&probe(&[
            ("disk.0.model", "SanDisk SD9SN8W128G1102"),
            ("disk.0.size_bytes", "128034708480"),
            ("disk.0.firmware", "X6106002"),
            (
                "disk.0.pnp",
                "SCSI\\DISK&VEN_SANDISK&PROD_SD9SN8W128G1102\\4&7E0C34&0&010000",
            ),
            ("disk.0.bus_type", "11"),
            ("disk.0.interface", "IDE"),
        ]));
        assert_eq!(d.len(), 1, "format probe nyata harus terbaca");
        assert_eq!(d[0].model, "SanDisk SD9SN8W128G1102");
        assert_eq!(d[0].firmware, "X6106002");
    }

    #[test]
    fn parses_a_single_disk() {
        let d = disks_from_probe(&probe(&[
            ("disk.0.model", "SanDisk SD9SN8W128G1102"),
            ("disk.0.size_bytes", "128034708480"),
            ("disk.0.bus_type", "11"),
            ("disk.0.firmware", "X6106002"),
        ]));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].size_gb(), 128);
        assert_eq!(d[0].bus, Some(Bus::Sata));
    }

    #[test]
    fn skips_blocks_without_model() {
        // Probe mencetak baris kosong bila WMI gagal untuk satu drive; drive
        // tanpa model tidak boleh muncul sebagai drive 0 GB.
        let d = disks_from_probe(&probe(&[
            ("disk.0.model", "   "),
            ("disk.0.size_bytes", "123"),
            ("disk.1.model", "Samsung SSD 980"),
            ("disk.1.size_bytes", "500107862016"),
            ("disk.1.bus_type", "17"),
        ]));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].model, "Samsung SSD 980");
        assert_eq!(d[0].bus, Some(Bus::Nvme));
    }

    #[test]
    fn unknown_bus_is_not_guessed() {
        // 99 bukan nilai yang dikenal; menebaknya sebagai SATA akan membuat
        // pemeriksaan "NVMe vs SATA" berbohong.
        assert_eq!(Bus::from_bus_type(99), Bus::Other);
        assert!(!Bus::from_bus_type(99).is_internal());
    }

    #[test]
    fn usb_is_not_treated_as_internal() {
        assert!(!Bus::from_bus_type(8).is_internal());
        assert_eq!(Bus::from_bus_type(8).label(), "USB");
    }

    #[test]
    fn size_uses_decimal_gb_not_gib() {
        // 256 GB pemasaran = 256.060.514.304 byte. Kalau dibagi 2^30 hasilnya
        // 238 dan setiap unit pabrik akan terlihat kurang kapasitas.
        let d = DiskInfo {
            size_bytes: 256_060_514_304,
            ..DiskInfo::default()
        };
        assert_eq!(d.size_gb(), 256);
    }
}
