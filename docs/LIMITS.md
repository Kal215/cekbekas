# LIMITS.md — Apa yang `cekbekas` TIDAK periksa

Daftar ini tampil di **setiap laporan** yang dihasilkan, bukan cuma di README.
Kalau sebuah tool diagnosa tidak bisa menyebutkan batasnya sendiri, angka yang dia
keluarkan tidak bisa dipercaya.

---

## Tidak diperiksa sama sekali

| Area | Kenapa tidak | Yang seharusnya dilakukan pembeli |
|---|---|---|
| **Dead pixel, stuck pixel, backlight bleed** | butuh tes visual di layar penuh; sensor tidak melaporkan | buka gambar polos hitam/putih/merah/hijau/biru layar penuh |
| **Retak halus, engsel longgar, bodi bekas bongkar** | fisik, tidak ada di sistem | raba dan lihat langsung; hitung sekrup |
| **Ketuk/benturan yang pernah dialami** | tidak terekam | periksa sudut bodi dan karet kaki |
| **Baterai drop** (mati mendadak di 30–40%) | butuh uji beban 1–2 jam | putar video sampai baterai habis, sekali |
| **Thermal throttling** | butuh stress test; hasil bergantung suhu ruangan | jalankan beban berat 10 menit, rasakan keyboard |
| **Kualitas panel** (IPS ditukar TN) | nomor panel sering tidak terbaca dari OS | cocokkan dengan spesifikasi resmi seri |
| **Riwayat servis / pernah jatuh** | tidak ada di sistem | minta nota servis ke penjual |
| **Status blacklist / unit curian** | tidak ada API publik yang bisa diandalkan | minta bukti pembelian asli |
| **Kualitas speaker, mikrofon, webcam** | hasilnya subjektif | rekam dan putar ulang di tempat |
| **Kondisi port fisik** (USB longgar, HDMI aus) | hanya bisa dites colok-cabut | bawa flashdisk dan kabel, tes satu-satu |
| **Kelengkapan** (charger, dus, bonus) | bukan data sistem | cocokkan dengan iklan |

## Diperiksa, tapi tidak bisa jadi vonis

| Area | Yang kita laporkan | Kenapa bukan vonis |
|---|---|---|
| **Kesehatan baterai** | wear level, siklus, tanggal produksi | kalibrasi BMS bisa melenceng; angka bisa dipulihkan dengan 2–3 siklus penuh |
| **Kesehatan storage** | SMART mentah (reallocated, pending, jam pakai) | SMART bagus bukan jaminan; SMART buruk hampir selalu benar |
| **Umur pemakaian** | jam pakai drive, tanggal instal OS | penjual bisa saja memang jarang memakai |
| **BIOS terkunci** | ada/tidaknya password | biner dan bisa diverifikasi sendiri di BIOS |
| **Keyboard** | pola repeat dan tombol mati | kerusakan intermiten bisa tidak muncul saat tes |
| **Konsistensi identitas** | serial placeholder, model tidak cocok | butuh dicocokkan dengan stiker fisik |

## Hal yang tidak mungkin dibuktikan dari software

- Sensor yang sengaja dipalsukan (driver dimodifikasi, firmware custom).
- Kerusakan yang hanya muncul di bawah beban atau suhu tertentu.
- Apakah unit pernah dibongkar orang yang tidak kompeten.
- Apakah harga yang diminta wajar — itu butuh data pasar, bukan data mesin.

---

## Kenapa daftar ini ada di laporan

Tool diagnosa gratis yang ada menulis "hasilnya bukan vonis final" sebagai
disclaimer umum. Itu benar, tapi tidak membantu: pembeli tetap tidak tahu apa
yang sudah dan belum diperiksa.

`cekbekas` melakukan sebaliknya: **menyebutkan satu per satu apa yang tidak
diperiksa**, supaya pembeli tahu bagian mana yang masih harus dia cek sendiri
dengan mata dan tangan.

Prinsipnya sederhana: **laporan yang jujur soal batasnya lebih berguna daripada
laporan yang terdengar lengkap.**
