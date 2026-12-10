# cekbekas

**Alat periksa laptop bekas: bukan "skor kesehatan", tapi daftar inkonsistensi
yang bisa kamu buktikan sendiri ke penjual.**

> Status: **v0.1 belum rilis — desain selesai, implementasi dimulai.**
> repo ini sekarang berisi spesifikasi + fixture dari mesin nyata. Jangan pakai
> untuk transaksi apa pun sampai bagian "Rilis" di bawah terisi.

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

```
[WARN] BAT-001  Baterai kemungkinan sudah diganti, atau counter siklus di-reset
                bukti: CycleCount=1, wear=6.21%, BIOS 2021
                cek sendiri: powercfg /batteryreport → bandingkan Cycle Count
                false positive: laptop selalu di charger, jarang pakai baterai
[CRIT] FIR-001  BIOS terkunci password
                bukti: variabel Setup tidak bisa dibaca tanpa elevate (err 1314)
                cek sendiri: masuk BIOS (F2), coba ubah satu setting lalu simpan
```

Tiga prinsip yang membedakan:

1. **Tiap temuan punya cara verifikasi manual** yang bisa dijalankan penjual
   maupun pembeli, tanpa aplikasi ini. Kalau tidak bisa, temuan itu dibuang.
2. **Keyakinan bersifat struktural.** `High` cuma boleh kalau ada ≥2 sumber
   berbeda yang sepakat — dijaga oleh test, bukan oleh niat baik.
3. **Batasnya disebut spesifik** di setiap laporan ([docs/LIMITS.md](docs/LIMITS.md)),
   bukan disclaimer umum.

## Dokumen

| File | Isi |
|---|---|
| [docs/FINDINGS.md](docs/FINDINGS.md) | katalog 23 anomali: klaim, bukti, cara verifikasi, risiko false positive, aturan korelasi |
| [docs/PLAN.md](docs/PLAN.md) | blueprint implementasi: model data, fallback chain, laporan ber-hash, roadmap 10 minggu |
| [docs/LIMITS.md](docs/LIMITS.md) | apa yang **tidak** diperiksa, dan kenapa itu justru penting |
| [docs/WHAT-DIDNT-WORK.md](docs/WHAT-DIDNT-WORK.md) | 7 hipotesis yang salah, dengan output nyata yang membantahnya |

## Fixture (data nyata, bukan karangan)

- `fixtures/battery-report.xml` — output `powercfg /batteryreport /xml` dari
  RedmiBook 15 (TIMI TM2039), serial sudah diredaksi.
- `fixtures/evsa_insyde_redmibook_slices.bin` + `.json` — 5 potongan 512 byte di
  sekitar header variabel UEFI (`Setup`, `Custom`, `InitSetupVariable`) dari
  dump SPI 12 MB. **Dump penuh tidak di-commit** (12 MB, dan berisi data
  platform); potongan ini cukup untuk parser test dan CI.

## Rencana rilis

- v0.1: baterai + identitas + laporan JSON ber-hash + `verify`
- v0.2: firmware (deteksi kunci BIOS) + keyboard phantom-repeat
- v0.3: storage SMART

## Lisensi

MIT (kode). Dokumen `docs/` CC BY 4.0.

## Pernyataan batas

Proyek ini **hanya membaca**. Tidak ada fitur menulis NVRAM, menghapus password
BIOS, atau menembus proteksi apa pun. Deteksi kunci firmware dilaporkan sebagai
temuan, dan berhenti di situ.
