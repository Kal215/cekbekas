# cekbekas

[![CI](https://github.com/Kal215/cekbekas/actions/workflows/ci.yml/badge.svg)](https://github.com/Kal215/cekbekas/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Kal215/cekbekas)](https://github.com/Kal215/cekbekas/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Alat periksa laptop bekas: bukan "skor kesehatan", tapi daftar inkonsistensi
yang bisa kamu buktikan sendiri ke penjual.**

> Status: **v0.4.0 sudah terbit** — binary Windows dan Linux bisa diunduh dari
> [Releases](https://github.com/Kal215/cekbekas/releases). Modul baterai, identitas,
> firmware, keyboard, dan identitas storage jalan di mesin nyata
> (`cargo test` → 200 test hijau, `clippy` nol warning). Kondisi drive (SMART)
> masih butuh hak admin — yang sudah jalan adalah pemeriksaan **kapasitas drive
> vs konfigurasi pabrik**. Jangan pakai untuk transaksi uang sampai bagian
> \"Rencana rilis\" di bawah terisi semua.

---

## Masalahnya

Beli laptop bekas itu tebak-tebakan. Tool diagnosa yang ada (gratis, buatan toko
servis) memberi angka: "wear baterai 22%", "SSD 93%". Masalahnya bukan angka —
masalahnya **angka itu tidak bisa dipakai untuk apa-apa**:

- nggak bisa dibuktikan ke penjual ("itu aplikasi kamu yang salah")
- nggak menangkap yang paling sering terjadi: **komponen diganti, unit
  di-refresh untuk dijual, BIOS dikunci**
- nggak memberi tahu bagian mana yang **belum** diperiksa

## Yang dilakukan `cekbekas`

Bukan memberi skor. Membandingkan beberapa sumber data satu sama lain, lalu
melaporkan **di mana ceritanya tidak nyambung** — dengan bukti mentah dan cara
verifikasi manual untuk tiap temuan.

Keluaran **nyata** dari `cekbekas run --age-years 5.5` pada RedmiBook 15 milik
penulis (ditempel apa adanya; tanda `…` hanya memotong teks yang panjang):

```
[battery] ok
  [WARN] BAT-001  (high)
        Siklus baterai tidak konsisten dengan umur perangkat: 1 siklus untuk
        perangkat berumur 5.5 tahun (perkiraan wajar 1375), sementara kapasitas
        sudah turun 3.95%. Baterai kemungkinan sudah diganti, atau penghitung
        siklusnya pernah di-reset.
        bukti:
          - powercfg-xml.CycleCount = 1
          - powercfg-xml.WearPercent = 3.95
          - powercfg-xml.DeviceAgeYears = 5.5
        cek sendiri: Jalankan `powercfg /batteryreport`, buka file HTML-nya, catat
        Cycle Count dan Full Charge Capacity …
        salah tuduh bila: Laptop yang selalu terpasang charger dan hampir tidak
        pernah memakai baterai bisa melaporkan siklus sangat rendah …

[storage] partial
      tidak terbaca: kondisi drive (SMART: jam pakai, write total, sektor rusak)
                     butuh hak admin; yang diperiksa di sini hanya identitasnya
      drive: SanDisk SD9SN8W128G1102 128 GB SATA
  [NOTE] STO-004  (medium)
        Drive terpasang 128 GB, sementara seri ini dijual pabrik dengan
        kapasitas 256 atau 512 GB. Drive yang lebih kecil dari konfigurasi
        terkecil adalah pola umum unit yang disiapkan ulang untuk dijual dengan
        komponen murah.
        bukti:
          - wmi-diskdrive.factory_capacities_gb = 256,512
          - kurasi-pabrik.source = https://www.mi.com/global/product/redmibook-15/specs/
          - kurasi-pabrik.curated_on = 2026-12-11

Kesimpulan (dari pola antar-temuan):
  - [high] Drive bukan konfigurasi pabrik, hanya satu slot RAM terisi, dan OS
    diinstal jauh setelah BIOS: pola unit yang disiapkan ulang untuk dijual
    dengan komponen seadanya.
    dari: STO-004 + IDN-005 + IDN-001
  - [medium] Baterai kemungkinan aftermarket, dipasang saat unit di-refresh
    untuk dijual: siklus di-reset, tanggal produksi kosong, dan Windows baru
    diinstal jauh setelah BIOS.
    dari: BAT-001 + BAT-002 + IDN-001

Ringkasan: 0 kritis, 1 peringatan, 5 catatan, 0 info
```

Perhatikan yang **tidak** muncul: `FIR-001` (BIOS terkunci) tidak ada di daftar
karena pembacaannya butuh admin, dan modul storage menyebut terus terang bahwa
kondisi drive belum diperiksa. Laporan yang tidak bisa mengatakan "saya tidak
memeriksa ini" adalah laporan yang menyesatkan.

Tiga prinsip yang membedakan:

1. **Tiap temuan punya cara verifikasi manual** yang bisa dijalankan penjual
   maupun pembeli, tanpa aplikasi ini. Kalau tidak bisa, temuan itu dibuang.
2. **Keyakinan bersifat struktural.** `High` cuma boleh kalau ada ≥2 sumber
   berbeda yang sepakat — dijaga oleh test, bukan oleh niat baik.
3. **Batasnya disebut spesifik** di setiap laporan ([docs/LIMITS.md](docs/LIMITS.md)),
   bukan disclaimer umum.

Gerbang `--fail-on` bisa disalahgunakan: ia hanya melihat temuan yang **ada**,
sehingga unit yang SMART-nya tidak terbaca lolos `--fail-on warn` dengan exit 0
— padahal justru kondisi drive yang paling ingin diketahui pembeli bekas. Karena
itu ada `--require-complete`, yang exit 1 bila ada modul yang belum benar-benar
diperiksa. Dua gerbang, dua pertanyaan berbeda: "ada temuan buruk?" dan "apakah
saya sudah cukup memeriksa untuk berani bilang tidak ada?".

## Dokumen

| File | Isi |
|---|---|
| [docs/FINDINGS.md](docs/FINDINGS.md) | katalog: 17 aturan + korelasi: klaim, bukti, cara verifikasi, risiko false positive, aturan korelasi |
| [docs/PLAN.md](docs/PLAN.md) | blueprint implementasi: model data, fallback chain, laporan ber-hash, roadmap 10 minggu |
| [docs/LIMITS.md](docs/LIMITS.md) | apa yang **tidak** diperiksa, dan kenapa itu justru penting |
| [docs/WHAT-DIDNT-WORK.md](docs/WHAT-DIDNT-WORK.md) | 7 hipotesis yang salah, dengan output nyata yang membantahnya |
| [docs/TESTING.md](docs/TESTING.md) | ujian yang benar-benar dijalankan: 200 test, 18 kasus CLI manual, dan 3 hal yang **tidak** lulus |

## Fixture — mana yang nyata, mana yang sintetis

**Nyata**, dibaca langsung dari mesin referensi (RedmiBook 15, TIMI TM2039):

- `fixtures/battery-report.xml` — output `powercfg /batteryreport /xml`, serial
  sudah diredaksi.
- `fixtures/evsa_insyde_redmibook_slices.bin` + `.json` — 5 potongan 512 byte di
  sekitar header variabel UEFI (`Setup`, `Custom`, `InitSetupVariable`) dari
  dump SPI 12 MB. **Dump penuh tidak di-commit** (12 MB, dan berisi data
  platform); potongan ini cukup untuk parser test dan CI.

**Sintetis**, dan disebut sintetis di kepala file:

- `fixtures/keyboard-phantom-trace.txt` — `provenance=synthetic`. Dibuat untuk
  mereproduksi **bentuk** gejala yang dilaporkan pada keyboard internal unit ini
  (`yyyyy`, `DDDDD`), karena rekaman jari sungguhan belum ada: keyboard internal
  sedang dinonaktifkan di mesin ini. Test mendeteksi file ini sebagai `KEY-001`
  — itu membuktikan **algoritmanya** jalan, bukan bahwa deteksinya pernah
  bertemu kerusakan fisik nyata. Lihat `docs/FINDINGS.md` §5.

## Bangun dan jalankan

Butuh Rust stable. Di Windows, build default (MSVC) langsung jalan kalau Visual
Studio Build Tools terpasang:

```bash
cargo test
cargo build --release
./target/release/cekbekas.exe battery --report fixtures/battery-report.xml --age-years 5.5
./target/release/cekbekas.exe verify laporan.txt
```

Tanpa MSVC (mis. hanya llvm-mingw), pakai target `x86_64-pc-windows-gnullvm` dan
arahkan linker lewat `.cargo/config.toml` lokal — file itu sengaja **tidak**
di-commit karena berisi path absolut mesin pengembang:

```toml
[target.x86_64-pc-windows-gnullvm]
linker = "C:\\path\\ke\\llvm-mingw\\bin\\x86_64-w64-mingw32-clang.exe"
ar     = "C:\\path\\ke\\llvm-mingw\\bin\\llvm-ar.exe"
```

### Perintah yang ada sekarang

| Perintah | Guna |
|---|---|
| `cekbekas battery --report <battery.xml> [--age-years N]` | analisis `powercfg /batteryreport /xml`, hasilkan laporan ber-digest |
| `cekbekas run [--age-years N] [--show-identity] [--fail-on <sev>] [--require-complete]` | jalankan semua modul yang tersedia di mesin ini (probe langsung, tanpa file) |
| `cekbekas input --record [--seconds N] [--guided] [--save <trace>]` | rekam sesi keyboard lewat Raw Input, analisis pola phantom repeat |
| `cekbekas input --trace <trace.txt>` | analisis rekaman tersimpan (bisa diulang, bisa dikirim) |
| `cekbekas verify <laporan.txt>` | cek apakah laporan masih utuh (exit 1 kalau diubah) |
| `--fail-on info\|notice\|warn\|critical` | jadikan temuan ≥ ambang sebagai exit code 1 (untuk gerbang CI) |
| `--show-identity` | tampilkan serial/UUID apa adanya (default: disamarkan jadi sha256 pendek) |

Contoh keluaran nyata ada di `docs/FINDINGS.md` §5 (studi kasus RedmiBook).

## Rencana rilis

- v0.1: baterai + identitas + firmware + laporan ber-digest + `verify` ← **sudah jalan**
- v0.2: keyboard phantom-repeat (KEY-001, KEY-004) ← **sudah jalan**
- v0.3: identitas storage — kapasitas drive vs tabel pabrik (STO-004) ← **sudah jalan**
- v0.4: laporan menyebut bagian yang **belum** diperiksa + `--require-complete` ← **sudah jalan**
- v0.5: keandalan sistem (Event Log: crash, WHEA, error disk, log dihapus) + layar (EDID: panel lebih baru dari BIOS, driver grafis) ← **sudah jalan**
- v0.6: prosesor — nama CPU vs spek seri (`CPU-001`) ← **sudah jalan**
- v0.7: kondisi storage — SMART: jam pakai, write total, sektor rusak (butuh hak admin)

### Modul yang sudah menghasilkan temuan

| Modul | Aturan | Status |
|---|---|---|
| `battery` | BAT-001..006 (siklus vs umur, tanggal kosong, wear, FCC>design, lompatan riwayat, runtime terukur) | jalan, diuji dengan fixture nyata |
| `identity` | IDN-001/002/004/005/006/007 (BIOS vs instal OS, serial placeholder, model/SKU/board, populasi RAM, kecepatan RAM, lisensi) | jalan, diuji dengan fixture nyata |
| `firmware` | FIR-002 (Secure Boot, **tanpa admin**), FIR-005 (UUID tidak wajar); FIR-001 butuh admin | jalan, diuji dengan fixture nyata |
| `storage` | STO-004 (kapasitas drive vs konfigurasi pabrik, tabel dikurasi + URL sumber) | jalan, tanpa admin |
| `storage` | STO-001..003, STO-005 | belum (SMART butuh admin; STO-005 butuh tabel kelas drive) |
| `input` | KEY-001 (phantom repeat), KEY-004 (tombol mati, hanya sesi `--guided`) | jalan; KEY-002/003 belum |
| `stability` | STB-001..005 (mati mendadak, error hardware WHEA, error disk, log sistem dihapus, cakupan log) | jalan, tanpa admin (Event Log `System`) |
| `display` | DSP-001 (panel dibuat setelah BIOS → kemungkinan diganti), DSP-002 (driver grafis belum terpasang) | jalan, tanpa admin (EDID `WmiMonitorID`) |
| `cpu` | CPU-001 (nama prosesor tidak ada di opsi pabrik seri ini → kemungkinan board diganti) | jalan, tanpa admin (tabel spek seri dikurasi + URL sumber) |

## Cara kerja laporan ber-digest

Tiap laporan diakhiri baris `digest: sha256:...` yang dihitung dari seluruh teks
laporan (tanpa baris digest itu sendiri). Siapa pun bisa memverifikasi tanpa
mempercayai aplikasi: `cekbekas verify laporan.txt`. Mengubah satu karakter
membuat verifikasi gagal — sudah diuji sebagai test integrasi (`tampering`).

## Lisensi

MIT (kode). Dokumen `docs/` CC BY 4.0.

## Pernyataan batas

Proyek ini **hanya membaca**. Tidak ada fitur menulis NVRAM, menghapus password
BIOS, atau menembus proteksi apa pun. Deteksi kunci firmware dilaporkan sebagai
temuan, dan berhenti di situ.
