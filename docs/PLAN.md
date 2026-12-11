# PLAN.md — Blueprint implementasi `cekbekas`

Dokumen ini menjawab satu pertanyaan: **bagaimana FINDINGS.md jadi kode tanpa jadi
"aplikasi ajaib" yang klaimnya nggak bisa dipertanggungjawabkan?**

Prinsip yang dipegang di seluruh proyek:

1. **Nggak ada finding tanpa bukti mentah.** Setiap `Finding` bawa `Evidence` yang
   berisi nilai asli + asal datanya. Kalau sumber datanya nggak tersedia, modulnya
   bilang "nggak bisa diperiksa" — bukan nebak.
2. **Nggak ada klaim tanpa cara verifikasi.** Field `how_to_verify` wajib, dan
   isinya langkah yang bisa dijalankan orang lain tanpa install apa pun.
3. **Degradasi itu fitur.** Sensor yang nggak ada, privilege yang kurang, WMI yang
   error — semua ini jadi status yang tampil di laporan, bukan exception yang
   ditelan diam-diam.
4. **Output deterministik.** Laporan yang sama harus menghasilkan hash yang sama
   (kecuali timestamp), supaya bisa diverifikasi ulang.

---

## 1. Struktur repo

```
cekbekas/
├── Cargo.toml                  # workspace
├── crates/
│   ├── cekbekas-core/          # tanpa I/O framework, tanpa unsafe di luar 1 modul
│   │   ├── src/lib.rs
│   │   ├── src/model.rs        # Finding, Evidence, Severity, Confidence, Report
│   │   ├── src/correlate.rs    # aturan korelasi antar-finding (FINDINGS.md §6)
│   │   ├── src/probe/mod.rs    # trait Probe + Registry
│   │   ├── src/probe/battery.rs
│   │   ├── src/probe/identity.rs
│   │   ├── src/probe/firmware.rs
│   │   ├── src/probe/storage.rs
│   │   ├── src/probe/keyboard.rs
│   │   └── src/sources/        # pembaca data mentah
│   │       ├── battery_report.rs   # parser XML powercfg (pure Rust, tanpa fs)
│   │       ├── wmi.rs              # pembungkus CIM/WMI
│   │       ├── evsa.rs             # parser UEFI variable store dari dump
│   │       └── smbios.rs
│   ├── cekbekas-cli/           # binary `cekbekas`
│   └── cekbekas-report/        # JSON + HTML/PDF + hash chain
├── fixtures/                   # data mesin referensi + satu fixture sintetis
├── docs/
│   ├── FINDINGS.md             # spesifikasi (B)
│   ├── PLAN.md                 # dokumen ini
│   ├── LIMITS.md               # batas yang diakui
│   └── WHAT-DIDNT-WORK.md      # hipotesis yang salah, dengan buktinya
└── .github/workflows/ci.yml
```

Alasan `core` bebas I/O framework: seluruh logika finding harus bisa diuji
dengan `cargo test` tanpa Windows, tanpa admin, tanpa hardware. Parser XML dan
parser EVSA adalah fungsi murni `&[u8] -> Result<T, ParseError>`. Itu yang bikin
repo ini bisa punya CI di GitHub Actions (Linux runner) walaupun produknya
Windows-only.

---

## 2. Model inti (`model.rs`)

```rust
pub enum Severity { Info, Notice, Warn, Critical }
pub enum Confidence { Low, Medium, High }

pub struct Evidence {
    pub source: &'static str,   // "powercfg-xml", "wmi-root\WMI", "smbios"
    pub field:  &'static str,   // "CycleCount"
    pub value:  String,         // nilai mentah, apa adanya
    pub note:   Option<String>, // mis. "kosong", "gagal dibaca"
}

pub struct Finding {
    pub id: &'static str,             // "BAT-001"
    pub severity: Severity,
    pub confidence: Confidence,
    pub claim: String,                // bahasa manusia
    pub evidence: Vec<Evidence>,
    pub how_to_verify: String,        // wajib, divalidasi di test
    pub false_positive: String,       // wajib
    pub escalate_if: Vec<&'static str>,
    pub module: ModuleId,             // baterai, storage, firmware, input, identitas
}

pub struct ModuleReport {
    pub module: ModuleId,
    pub status: ModuleStatus,         // Ok | NeedsAdmin | Unavailable(reason)
    pub findings: Vec<Finding>,
    pub raw: Option<String>,          // ringkasan data mentah
}
```

**Invarian yang dites** (`tests/invariants.rs`):

- `!finding.how_to_verify.is_empty()` — kalau kosong, `cargo test` gagal.
- `!finding.false_positive.is_empty()`
- `finding.id` cocok dengan regex `^(BAT|STO|FIR|IDN|KEY)-\d{3}$`
- `finding.id` harus ada di registry `docs/FINDINGS.md` (dibaca saat build lewat
  `include_str!`) — ini mencegah nambah finding tanpa dokumentasi.
- `Confidence::High` hanya boleh kalau `evidence.len() >= 2` **dan** sumbernya beda.

Invarian terakhir itu yang paling penting: **secara struktural mustahil mengklaim
"high confidence" dari satu sumber.** Kalau nanti ada PR/commit yang ngelanggar,
`cargo test` merah.

---

## 3. Kontrak `Probe`

```rust
pub trait Probe {
    fn module(&self) -> ModuleId;
    fn requires_admin(&self) -> bool { false }
    fn run(&self, ctx: &Ctx) -> ModuleReport;
}

pub struct Ctx {
    pub elevate_hint: bool,      // user sudah jalanin elevated?
    pub redact: bool,            // mode redaksi data sensitif
    pub now: SystemTime,         // di-inject supaya test deterministik
    pub scratch: PathBuf,
}
```

Aturan:
- Probe **tidak boleh** `panic`. Semua kegagalan → `ModuleStatus::Unavailable(reason)`.
- Probe **tidak boleh** menulis ke device. Read-only, tanpa kecuali.
- Probe **harus** cepat: target 5 detik per modul, kecuali yang didokumentasikan
  (sesi keyboard butuh interaksi manusia).

---

## 4. Fallback chain (bukan opsional — ini spesifikasi)

Kegagalan API Windows itu bagian dari desain. Tiap modul punya rantai eksplisit,
dan **setiap fallback yang gagal dicatat sebagai `Evidence`** supaya laporan
tahu apa yang nggak kebaca.

| Modul | Rantai | Yang diamati di mesin referensi |
|---|---|---|
| Baterai | `powercfg /batteryreport /xml` → WMI `BatteryFullChargedCapacity` + `BatteryCycleCount` + `BatteryStaticData` → `Win32_Battery` | `BatteryStaticData` **gagal** (`Generic failure`); jalur XML berhasil penuh |
| Storage identitas | `Win32_DiskDrive` → `Get-PhysicalDisk` | jalan tanpa admin |
| Storage SMART | NVMe `IOCTL_STORAGE_QUERY_PROPERTY` → ATA `SMART_RCV_DRIVE_DATA` → `smartctl.exe` (bundled) → `Get-StorageReliabilityCounter` | semua butuh elevate; `\\.\PhysicalDrive0` → err 2 tanpa admin |
| Firmware | `GetFirmwareEnvironmentVariableW` → dump EVSA dari file → `Win32_BIOS` | err **1314** tanpa admin |
| Secure Boot | `Confirm-SecureBootUEFI` → WMI | *Access was denied* tanpa admin |
| Keyboard | Raw Input `WM_INPUT` | jalan tanpa admin |

**UX wajib:** tiap modul tampil dengan badge sumber datanya —
`[baterai] ok (powercfg)` / `[storage] butuh admin` / `[firmware] tidak tersedia`.
Pembeli jadi tahu mana yang benar-benar diperiksa dan mana yang nggak.

---

## 5. Sesi keyboard terpandu (`keyboard.rs`)

Ini modul paling orisinal, dan paling gampang dirusak kalau asal-asalan.

**Desain sesi:**

1. Prompt: *"Ketik kalimat ini apa adanya, jangan dihapus: `pak tua naik sepeda lipat ke pasar baru pagi ini`"*
2. Rekam setiap `WM_INPUT`: `(scancode, flags, qpc_timestamp)`.
3. Prompt 2: *"Tekan dan tahan `A` selama 2 detik, lalu lepas."* → mengkalibrasi
   interval auto-repeat OS di mesin itu (supaya nggak salah tuduh).
4. Prompt 3: matriks — tekan semua tombol satu per satu, ada grid progres.

**Deteksi `KEY-001` (phantom repeat)** — bedanya harus jelas dari auto-repeat sah:

```
auto-repeat OS      : interval hampir konstan (khas ±33 ms, toleransi 15%)
phantom repeat      : tidak konstan, dan muncul saat tombol LAIN sedang ditekan
```

Algoritma: untuk tiap scancode, hitung run `KeyDown` berturut-turut tanpa `KeyUp`.
Kalau run ≥ 3 **dan** koefisien variasi interval > 25% **dan** ada KeyDown scancode
lain di antaranya → `KEY-001`. Kalau intervalnya konstan → itu auto-repeat, abaikan.

**Kenapa ini bukan tebakan:** kita punya ground truth di `fixtures/keyboard-phantom-trace.txt`
— **sintetis**, mereproduksi bentuk gejala nyata dari keyboard internal RedmiBook (pola
`yyyyy`, `DDDDD`). Lihat kepala file untuk apa yang diklaim dan apa yang tidak diklaim.
Test suite harus mendeteksi fixture itu sebagai `KEY-001`, **dan** harus
menolak rekaman auto-repeat sah (dibuat dengan menahan tombol di keyboard eksternal)
sebagai negatif. Dua test itu minimal; tanpa keduanya, modul ini nggak boleh rilis.

**Privasi:** rekaman mentah tidak disimpan ke laporan. Yang masuk laporan cuma
jumlah kejadian dan scancode yang terkena.

---

## 6. Laporan yang bisa diverifikasi

Format `report.json`:

```json
{
  "schema": "cekbekas/report/v1",
  "generated_at": "2026-12-10T11:39:00+07:00",
  "machine": { "manufacturer": "...", "model": "...", "bios": "...", "os_build": "..." },
  "modules": [ { "module": "battery", "status": "ok", "findings": [ ... ] } ],
  "summary": { "critical": 2, "warn": 1, "notice": 2, "info": 1 },
  "limits": [ "tidak memeriksa dead pixel", "tidak memeriksa thermal", "..." ],
  "digest": "sha256:..."
}
```

Aturan:
- `digest` = SHA-256 dari JSON **dengan `generated_at` dikosongkan** — supaya
  dua run di mesin yang sama menghasilkan digest identik. Ini yang bikin klaim
  "laporan ini bukan hasil editan" bisa dites.
- `cekbekas verify report.json` → hitung ulang digest, bandingkan. Exit code 0/1.
- `machine.serial` **tidak masuk** default. Ada `--include-identifiers` untuk itu,
  dan laporannya lalu ditandai `"sensitive": true`.
- Field `limits` wajib ada, sumbernya `docs/LIMITS.md` (`include_str!`), jadi
  daftar batas nggak bisa "lupa" ditulis di laporan.

Laporan HTML/PDF diturunkan dari JSON yang sama — bukan jalur terpisah. Satu
sumber kebenaran.

---

## 7. Parser EVSA (`sources/evsa.rs`)

Fungsi murni: `parse_var_store(bytes: &[u8]) -> Vec<VarHeader>`.

Struktur header EDK II (`VariableFormat.h`), yang sudah dikonfirmasi ada di dump
mesin referensi pada offset `0x3179E`, `0x33762`, `0xB18F5`, `0xB5460`:

```
offset 0   u16  StartId        (0x55AA)
offset 2   u8   State
offset 3   u8   Reserved
offset 4   u32  Attributes
offset 8   u32  MonotonicCount  (0 untuk var non-auth)
offset 12  u64  TimeStamp
offset 20  u32  PubKeyIndex
offset 24  u32  NameSize        (UTF-16, termasuk NUL)
offset 28  u32  DataSize
offset 32  16B  VendorGuid
offset 48  ...  Name (UTF-16LE), lalu Data
```

Bukti dari dump nyata (dipakai sebagai fixture test):

| Offset | GUID | Nama | Attributes | NameSize | DataSize |
|---|---|---|---|---|---|
| `0x3179E` | `A04A27F4-...-39511302113D` | `Custom` | `0x7` | `0x0E` | `0x4B0` |
| `0x33762` | `A04A27F4-...` | `Setup` | `0x7` | `0x0C` | `0x4B0` |
| `0x3355B` | `A04A27F4-...` | `InitSetupVariable` | `0x7` | `0x24` | `0x1` |
| `0xB18F5` | `A04A27F4-...` | `Setup` | `0x7` | `0x0C` | `0x4B0` |
| `0xB5460` | `A04A27F4-...` | `Setup` | `0x7` | `0x0C` | `0x4B0` |

Dua instance `Setup` (primary + backup) adalah hal normal untuk store dengan
wear-leveling; parser harus mengembalikan **semua** instance, dan pemanggil yang
memilih mana yang aktif (mis. berdasarkan `State` / `TimeStamp` terbaru).

Test parser: fixture dump asli 12 MB → harus menemukan 5 header di atas dengan
nama + GUID persis. Ini test yang bisa jalan di CI Linux tanpa hardware.

**Batas etis:** modul ini **hanya membaca**. Tidak ada kode untuk menulis,
menghapus, atau menembus password di repo ini. Yang ada: `FIR-001` melaporkan
"terkunci", lalu berhenti.

---

## 8. Roadmap eksekusi

| Minggu | Isi | Definisi selesai |
|---|---|---|
| 1 | Workspace + `model.rs` + invariant tests + fixture baterai | `cargo test` hijau, `BAT-003` bisa dihitung dari XML nyata |
| 2 | `battery_report.rs` lengkap + `BAT-001/002/004/005` | `cekbekas battery` keluar temuan benar di mesin referensi |
| 3 | `identity.rs` + `IDN-001..005` | `IDN-001` menangkap "OS 2026 vs BIOS 2021" |
| 4 | `report.rs` + `digest` + `verify` | dua run → digest sama; `verify` gagal kalau JSON diubah 1 byte |
| 5 | `evsa.rs` + `FIR-001` (deteksi saja) | fixture dump → 5 header benar; `FIR-001` jalan elevated |
| 6 | `keyboard.rs`: rekam + `KEY-001` + 2 test (positif/negatif) | fixture phantom terdeteksi, auto-repeat sah ditolak |
| 7 | `storage.rs` rantai SMART | minimal satu jalur berhasil elevated; sisanya tercatat `Unavailable` |
| 8 | HTML report | laporan bisa dibuka dan dipahami non-teknis |
| 9 | `docs/LIMITS.md`, `WHAT-DIDNT-WORK.md`, README | repo bisa dibaca orang luar dalam 3 menit |
| 10 | Rilis v0.1 + CI + demo 60 detik | binary di Releases, CI hijau, video ada |

**Yang sengaja ditunda ke v2:** tabel kurasi per model (`STO-004/005`, `FIR-003/004`),
panel/datasheet, dan apa pun yang butuh basis data model laptop. Itu kerja data,
bukan kerja teknis, dan nggak boleh menahan v0.1.

---

## 9. Risiko teknis & mitigasi

| Risiko | Dampak | Mitigasi |
|---|---|---|
| WMI gagal di unit tertentu (seperti `BatteryStaticData` di mesin referensi) | modul kosong | rantai fallback + status `Unavailable` yang jujur, bukan nol |
| SMART butuh admin, pembeli nggak mau elevate | storage nggak kebaca | tampilkan jelas "butuh admin", jangan diam-diam skip |
| Windows Defender SmartScreen blokir binary unsigned | user nggak berani jalanin | build dari source + dokumentasi hash binary di Releases |
| False positive bikin orang nego tanpa dasar | kredibilitas hancur | `false_positive` wajib per finding + `confidence` struktural |
| Data sensitif (serial, OEM key) bocor di laporan | bahaya nyata | `redact` default on, key **tidak pernah** dibaca ke laporan |
| Sesi keyboard terlalu ribet di meja penjual | modul nggak dipakai | 3 prompt, target < 90 detik, bisa di-skip |

---

## 10. Definisi "v0.1 layak rilis"

Semua harus benar, bukan sebagian:

- [ ] `cargo test` hijau di CI (Linux) tanpa hardware
- [ ] `cargo clippy -- -D warnings` bersih
- [ ] Dijalankan di minimal **2 mesin berbeda** (satu RedmiBook referensi, satu lainnya)
- [ ] Setiap finding yang aktif punya entri di `docs/FINDINGS.md`
- [ ] `cekbekas verify` menolak laporan yang diubah
- [ ] `docs/LIMITS.md` tampil di laporan
- [ ] README: satu paragraf masalah, satu screenshot, satu perintah menjalankan
- [ ] Tidak ada commit yang berisi token, serial number, atau dump BIOS penuh
