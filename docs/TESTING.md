# UJIAN TESTING — apa yang benar-benar dijalankan

Dokumen ini mencatat **cara** proyek ini diuji, bukan hanya hasilnya. Tujuannya
supaya orang lain bisa mengulang ujian yang sama, dan supaya klaim di README
bisa ditelusuri ke satu perintah yang konkret.

Terakhir dijalankan: 2026-12-29, pada Windows 11 (RedmiBook 15, TIMI TM2039).

---

## 1. Ujian otomatis

| Lapis | Perintah | Jumlah |
|---|---|---|
| Unit core | `cargo test -p cekbekas-core --lib` | 107 |
| Invarian model | `cargo test -p cekbekas-core --test invariants` | 11 |
| Unit CLI | `cargo test -p cekbekas-cli --bin cekbekas` | 43 |
| Integrasi CLI (binary sungguhan) | `cargo test -p cekbekas-cli --test cli` | 9 |
| **Total** | `cargo test` | **170** |

Semua hijau. `cargo clippy --all-targets` → 0 warning, `cargo fmt --check` bersih.

Yang **sengaja** dijaga oleh test, bukan oleh niat baik:

- Tidak ada `Finding` tanpa `how_to_verify` dan `false_positive` (invarian model).
- `High` hanya boleh dengan ≥2 sumber yang berbeda.
- Setiap ID di pola korelasi benar-benar bisa dihasilkan (`every_pattern_id_is_producible`).
- `escalate_if` tidak bisa menaikkan keyakinan dari finding yang membaca sumber
  yang sama (`same_source_findings_cannot_escalate_each_other`).
- Laporan yang tidak diubah lolos `verify`; satu karakter diubah membuatnya gagal.
- Modul yang belum `ok` muncul di bagian "Yang TIDAK diperiksa", lengkap dengan
  alasannya (`unchecked_modules_appear_in_the_bounds_section`).
- `input` tidak boleh dilaporkan `needs-admin` (`input_module_is_not_reported_as_needing_admin`).

## 2. Ujian manual CLI (yang tidak tercakup unit test)

Dijalankan langsung pada binary: argumen salah, file salah, batas, dan keluaran.
Kolom "sebelum" adalah perilaku yang ditemukan — empat di antaranya **bug nyata**
yang lalu diperbaiki.

| Kasus | Sebelum | Sesudah |
|---|---|---|
| `battery --report sampah.xml` | laporan `[battery] unavailable` + **exit 0** | pesan "isinya bukan laporan `powercfg`" + exit 2 |
| `battery --report file-kosong` | sama seperti di atas | exit 2 |
| `battery --report file-biner` | sama seperti di atas | exit 2 |
| `input --trace teks-acak.txt` | laporan "0 kejadian" + **exit 0** | "ini bukan rekaman cekbekas" + exit 2 |
| `run --age-years abc` | diam-diam diabaikan, laporan jalan | "--age-years butuh angka tahun yang valid" + exit 2 |
| `run --age-years` (tanpa nilai) | diam-diam diabaikan | exit 2 |
| `input --record --seconds 0` | "keyboard mungkin tidak terdeteksi" | "--seconds harus antara 1 dan 600" + exit 2 |
| `input --record --seconds 601` | merekam 10 menit | exit 2 |
| `run --fail-on gampang` | exit 2 | exit 2 (sudah benar) |
| `run --tidak-ada` | exit 2 | exit 2 (sudah benar) |
| `verify` tanpa argumen | exit 2 | exit 2 |
| `verify file tidak ada` | exit 2 | exit 2 |
| `verify file kosong / teks acak / biner` | exit 1 "tidak memuat baris digest" | sama |
| `input` tanpa argumen | exit 2 + contoh pemakaian | sama |
| `input --trace tidak ada` | exit 2 | sama |
| `run` (default) | exit 0, redaksi aktif (serial/UUID tidak bocor) | sama |
| `run --show-identity` | serial/UUID tampil (disengaja) | sama |
| `verify` laporan diubah 1 karakter | exit 1, kedua digest dicetak | sama |

Bukti angka: `grep -c` untuk serial/UUID pada laporan default **0**, pada
`--show-identity` ≥1. Laporan diubah 1 karakter → `verify` exit 1.

## 3. Yang **tidak** lulus ujian

Ini bagian yang paling penting untuk dibaca.

- **SMART (`STO-001..003`) belum bisa diuji.** `Get-StorageReliabilityCounter`
  → `PermissionDenied` tanpa elevasi; `\\.\PhysicalDrive0` tidak bisa dibuka;
  `smartctl` tidak terpasang. Yang terbaca tanpa admin hanya
  `Get-PhysicalDisk` (HealthStatus/MediaType/Size) dan identitas drive dari
  `Win32_DiskDrive`. Karena itu `[storage]` dilaporkan `partial` dan
  `--require-complete` sengaja menolak laporan ini.
- **`KEY-001` belum pernah bertemu kerusakan keyboard fisik nyata.** Yang
  terverifikasi: fixture sintetis menyala (48 kejadian), rekaman acak tidak
  menyala. Keyboard internal unit referensi sedang dinonaktifkan
  (`i8042prt Start=4`) dan butuh reboot untuk diuji.
- **`run` di CI bukan di laptop.** Smoke test `run` di GitHub Actions hanya
  membuktikan laporannya tercetak, bisa diverifikasi, dan gerbang
  `--require-complete` menolak laporan yang belum lengkap — bukan bahwa angka
  temuannya benar di mesin pembaca.

## 4. Cara mengulang ujian ini

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd cekbekas
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# Uji manual bagian 2
cargo build --release
./target/release/cekbekas battery --report fixtures/battery-report.xml --age-years 5.5 > report.txt
./target/release/cekbekas verify report.txt
sed 's/6.21%/0.21%/' report.txt > tampered.txt
./target/release/cekbekas verify tampered.txt   # harus exit 1
```

Di Windows ada tambahan yang membutuhkan mesin nyata:

```powershell
.\target\release\cekbekas.exe run --age-years 5.5
.\target\release\cekbekas.exe run --age-years 5.5 --require-complete   # exit 1 di mesin ini
```
