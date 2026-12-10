//! Parser UEFI variable store (EDK II `VariableFormat.h`), GUID-anchored.
//!
//! Kenapa GUID-anchored dan bukan scan `0x55AA`: pada dump SPI penuh, scan
//! signature menghasilkan nol header yang sah (lihat `docs/WHAT-DIDNT-WORK.md`
//! §4). Yang berhasil adalah mencari GUID store yang dikenal, lalu **mundur 32
//! byte** ke awal header, dan memvalidasi field-fieldnya.
//!
//! Layout header (`EFI_VARIABLE_HEADER`, little-endian):
//!
//! ```text
//! 0x00 u16 StartId (0x55AA)   0x02 u8 State        0x03 u8 Reserved
//! 0x04 u32 Attributes          0x08 u32 MonotonicCount
//! 0x0C u64 TimeStamp          0x14 u32 PubKeyIndex
//! 0x18 u32 NameSize           0x1C u32 DataSize
//! 0x20 16B VendorGuid         0x30 UTF-16LE Name (NameSize bytes) lalu Data
//! ```
//!
//! Ini modul **baca saja**. Tidak ada fungsi untuk menulis, menghapus, atau
//! menembus password firmware, dan itu keputusan desain yang disengaja.

/// GUID store `Setup` Insyde H2O yang dikonfirmasi ada di dump referensi.
///
/// Disimpan sebagai **16 byte mentah** seperti yang tertulis di disk, bukan
/// `u128`. Alasannya: GUID UEFI ditulis sebagai tiga field little-endian +
/// satu array big-endian, jadi `u128::to_le_bytes()` dari nilai numerik
/// "A04A27F4-DF00-..." **tidak** menghasilkan urutan byte di flash. Memakai
/// `[u8;16]` menghapus seluruh kelas bug itu. Urutan ini terbukti cocok dengan
/// dump (`docs/WHAT-DIDNT-WORK.md` §5).
pub type Guid = [u8; 16];

/// `A04A27F4-DF00-4D42-B552-39511302113D` dalam urutan byte on-disk.
pub const GUID_INSYDE_SETUP: Guid = [
    0xF4, 0x27, 0x4A, 0xA0, // Data1 (LE)
    0x00, 0xDF, // Data2 (LE)
    0x42, 0x4D, // Data3 (LE)
    0xB5, 0x52, 0x39, 0x51, 0x13, 0x02, 0x11, 0x3D, // Data4 (BE)
];

/// Panjang header tetap, sampai awal array nama.
pub const HEADER_LEN: usize = 0x30;

/// `StartId` yang sah.
pub const START_ID: u16 = 0x55AA;

/// Atribut yang dianggap masuk akal (subset yang lazim).
const KNOWN_ATTRS: [u32; 8] = [0x1, 0x2, 0x3, 0x4, 0x6, 0x7, 0x27, 0x47];

/// Satu header variabel yang berhasil divalidasi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarHeader {
    /// Offset header di dalam buffer yang di-parse.
    pub offset: usize,
    /// `0x55AA` untuk entri NVRAM hidup, `0` untuk entri varstore default.
    pub start_id: u16,
    pub state: u8,
    pub attributes: u32,
    pub monotonic_count: u32,
    pub timestamp: u64,
    pub pub_key_index: u32,
    pub name_size: u32,
    pub data_size: u32,
    /// GUID dalam bentuk byte on-disk (16 byte).
    pub guid: Guid,
    /// Nama variabel, sudah di-decode dari UTF-16LE.
    pub name: String,
    /// Offset awal data variabel.
    pub data_offset: usize,
}

impl VarHeader {
    /// GUID dalam format kanonik `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
    #[must_use]
    pub fn guid_string(&self) -> String {
        format_guid(&self.guid)
    }

    /// Apakah ini entri NVRAM hidup (`StartId` terisi) atau salinan default
    /// di volume firmware?
    ///
    /// Bedanya penting: entri default berasal dari image BIOS, jadi isinya
    /// tidak membuktikan apa pun tentang apa yang pernah diubah pemilik
    /// sebelumnya. Laporan harus membedakan keduanya.
    #[must_use]
    pub fn is_default_entry(&self) -> bool {
        self.start_id == 0
    }
}

/// Format GUID 16 byte on-disk ke string kanonik `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
///
/// Tiga grup pertama ditulis little-endian, empat grup terakhir big-endian —
/// sesuai `EFI_GUID` di UEFI spec.
#[must_use]
pub fn format_guid(g: &Guid) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[3], g[2], g[1], g[0],
        g[5], g[4],
        g[7], g[6],
        g[8], g[9],
        g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// Validasi satu kandidat header pada `offset`.
///
/// Ada dua bentuk header yang ditemukan di dump nyata:
///
/// 1. **Entri NVRAM hidup** — `StartId` = `0x55AA`, atribut dan state terisi.
/// 2. **Entri varstore default** — `StartId` = 0 dan atribut = 0. Ini salinan
///    template dari image firmware; GUID dan field ukuran tetap valid, tapi
///    isinya tidak membuktikan riwayat perubahan apa pun.
///
/// Keduanya diterima dan dibedakan lewat [`VarHeader::is_default_entry`], karena
/// menolak bentuk kedua akan membuang seluruh data referensi (5 dari 5 entri di
/// `RedmiBook` adalah bentuk ini — lihat `docs/WHAT-DIDNT-WORK.md`).
///
/// Mengembalikan `None` bila field-field tidak mungkin: atribut tak dikenal pada
/// entri hidup, ukuran nama/data di luar batas, atau nama bukan UTF-16 terbaca.
#[must_use]
pub fn parse_header_at(buf: &[u8], offset: usize) -> Option<VarHeader> {
    let hdr = buf.get(offset..offset + HEADER_LEN)?;

    let start_id = u16::from_le_bytes([hdr[0], hdr[1]]);
    if start_id != START_ID && start_id != 0 {
        return None;
    }
    let is_default = start_id == 0;

    let state = hdr[2];
    // State 0x3F/0xFF = terhapus/sudah tidak dipakai — hanya relevan untuk
    // entri hidup; entri default selalu 0.
    if !is_default && (state == 0xFF || state == 0x3F) {
        return None;
    }

    let attributes = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if is_default {
        if attributes != 0 {
            return None;
        }
    } else if !KNOWN_ATTRS.contains(&attributes) {
        return None;
    }

    let monotonic_count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let timestamp = u64::from_le_bytes([
        hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
    ]);
    let pub_key_index = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let name_size = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let data_size = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);

    // Batas wajar: nama harus genap dan tidak kosong, muat di buffer.
    if name_size == 0 || name_size % 2 != 0 || name_size > 512 {
        return None;
    }
    if data_size > 0x10_0000 {
        return None;
    }

    let mut guid = [0u8; 16];
    guid.copy_from_slice(&hdr[32..48]);

    let name_start = offset + HEADER_LEN;
    let name_end = name_start.checked_add(name_size as usize)?;
    let name_raw = buf.get(name_start..name_end)?;

    let name = decode_utf16le(name_raw)?;
    if name.is_empty() {
        return None;
    }

    let data_offset = name_end;
    // Data boleh terpotong di ujung buffer (kita hanya carve sebagian), tapi
    // harus benar-benar ada isinya di buffer kalau ukurannya kecil.
    if data_size > 0 && buf.len() > data_offset {
        let available = buf.len() - data_offset;
        if data_size as usize > available + 4096 {
            // toleransi untuk slice yang dipotong, tapi tidak untuk angka ngawur
            return None;
        }
    }

    Some(VarHeader {
        offset,
        start_id,
        state,
        attributes,
        monotonic_count,
        timestamp,
        pub_key_index,
        name_size,
        data_size,
        guid,
        name,
        data_offset,
    })
}

/// Decode UTF-16LE, tolak kalau ada karakter kontrol tak wajar.
fn decode_utf16le(raw: &[u8]) -> Option<String> {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut s = String::with_capacity(units.len());
    for u in units {
        if u == 0 {
            break;
        }
        let c = char::from_u32(u32::from(u))?;
        if c.is_control() && c != '\t' {
            return None;
        }
        s.push(c);
    }
    Some(s)
}

/// Cari semua variabel dengan GUID tertentu di dalam buffer.
///
/// Karena `Setup` bisa muncul beberapa kali (primary + backup + instance lain),
/// fungsi ini mengembalikan **semua** yang valid dan membiarkan pemanggil memilih
/// berdasarkan `state`/`timestamp`.
#[must_use]
pub fn find_vars_with_guid(buf: &[u8], guid: Guid) -> Vec<VarHeader> {
    let needle = guid;
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 16 <= buf.len() {
        if buf[i..i + 16] == needle {
            // GUID berada di header+0x20, jadi coba 32 byte sebelum, dan
            // toleransi ±4 byte untuk store yang tidak sejajar.
            let mut found = false;
            for back in 24..=40usize {
                if i < back {
                    continue;
                }
                if let Some(h) = parse_header_at(buf, i - back) {
                    if h.guid == guid && !out.iter().any(|x: &VarHeader| x.offset == h.offset) {
                        out.push(h);
                        found = true;
                        break;
                    }
                }
            }
            let _ = found;
            i += 16;
        } else {
            i += 1;
        }
    }
    out.sort_by_key(|h| h.offset);
    out
}

#[cfg(test)]
#[allow(clippy::manual_assert)] // sengaja `assert!(is_empty())` agar pesan gagal terbaca
#[allow(clippy::collapsible_if)] // `if` bersarang lebih terbaca daripada rantai `&&` panjang
mod tests {
    use super::*;

    /// 5 slice 512-byte dari dump SPI `RedmiBook` (lihat fixtures/*.json).
    const SLICES: &[u8] = include_bytes!("../../../../fixtures/evsa_insyde_redmibook_slices.bin");

    #[test]
    fn finds_all_setup_guid_instances_in_real_dump_slices() {
        let vars = find_vars_with_guid(SLICES, GUID_INSYDE_SETUP);
        assert_eq!(vars.len(), 5, "dump referensi punya 5 header: {vars:#?}");

        let names: Vec<&str> = vars.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Custom", "InitSetupVariable", "Setup", "Setup", "Setup"],
            "urutan berdasarkan offset"
        );
    }

    #[test]
    fn setup_headers_match_known_offsets_and_sizes() {
        let vars = find_vars_with_guid(SLICES, GUID_INSYDE_SETUP);
        let custom = &vars[0];
        assert_eq!(custom.offset, 0x000);
        assert_eq!(custom.name_size, 0x0E);
        assert_eq!(custom.data_size, 0x4B0);

        let setup = vars.iter().find(|v| v.name == "Setup").unwrap();
        assert_eq!(setup.name_size, 0x0C);
        assert_eq!(setup.guid_string(), "a04a27f4-df00-4d42-b552-39511302113d");
        assert_eq!(setup.data_offset, setup.offset + HEADER_LEN + 0x0C);
    }

    /// Temuan penting dari dump nyata: kelima entri adalah template varstore
    /// bawaan image BIOS (`StartId` = 0), bukan NVRAM hidup. Kalau parser
    /// menganggapnya NVRAM, laporan akan mengklaim bisa melihat riwayat
    /// perubahan pemilik sebelumnya — itu klaim palsu.
    #[test]
    fn all_reference_entries_are_firmware_defaults_not_live_nvram() {
        let vars = find_vars_with_guid(SLICES, GUID_INSYDE_SETUP);
        assert_eq!(vars.len(), 5);
        for v in &vars {
            assert_eq!(v.start_id, 0x0000, "{} bukan entri default", v.name);
            assert_eq!(v.attributes, 0, "{} punya atribut tak terduga", v.name);
            assert!(v.is_default_entry(), "{} harus ditandai default", v.name);
        }
    }

    #[test]
    fn init_setup_variable_is_one_byte() {
        let vars = find_vars_with_guid(SLICES, GUID_INSYDE_SETUP);
        let init = vars.iter().find(|v| v.name == "InitSetupVariable").unwrap();
        assert_eq!(init.data_size, 1);
    }

    #[test]
    fn rejects_buffer_without_known_guid() {
        let junk = vec![0xAAu8; 4096];
        assert_eq!(find_vars_with_guid(&junk, GUID_INSYDE_SETUP), Vec::new());
    }

    #[test]
    fn rejects_guid_present_but_header_invalid() {
        // GUID valid tapi field di sekitarnya sampah: tidak boleh jadi header.
        let mut buf = vec![0u8; 256];
        buf[32..48].copy_from_slice(&GUID_INSYDE_SETUP);
        assert_eq!(find_vars_with_guid(&buf, GUID_INSYDE_SETUP), Vec::new());
    }

    #[test]
    fn blank_scan_would_have_found_nothing_in_full_dump() {
        // Regresi untuk WHAT-DIDNT-WORK §4: scan murni 0x55AA pada fixture ini
        // menghasilkan nol header, karena entri varstore default punya
        // `StartId` = 0. Tanpa anchor GUID, seluruh data referensi tidak
        // ditemukan sama sekali.
        let mut naive_hits = 0;
        for i in 0..SLICES.len().saturating_sub(2) {
            if SLICES[i] == 0xAA && SLICES[i + 1] == 0x55 {
                if parse_header_at(SLICES, i).is_some() {
                    naive_hits += 1;
                }
            }
        }
        assert_eq!(naive_hits, 0, "fixture ini tidak punya StartId 0x55AA");
        assert_eq!(find_vars_with_guid(SLICES, GUID_INSYDE_SETUP).len(), 5);
    }
}
