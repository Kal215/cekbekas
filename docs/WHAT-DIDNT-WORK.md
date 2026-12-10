# WHAT-DIDN'T-WORK.md — Hipotesis yang salah, dengan buktinya

Bagian ini ada karena proyek yang dibantu agent punya satu kelemahan khas:
semuanya kelihatan masuk akal. Yang membedakan riset sungguhan dari tebakan
rapi adalah **catatan tentang apa yang ternyata tidak benar.**

Setiap entri: apa yang gw kira, apa yang sebenarnya, dan bagaimana gw tahu.

---

## 1. "`BatteryStaticData` harusnya jalan tanpa admin"

**Dugaan:** WMI namespace `root\WMI` bisa dibaca user biasa, jadi `DesignCapacity`
dan `CycleCount` bisa diambil langsung tanpa `powercfg`.

**Kenyataan:** gagal.

```
Get-CimInstance -Namespace root\WMI -ClassName BatteryStaticData
→ Get-CimInstance : Generic failure
```

Padahal `BatteryFullChargedCapacity` (44050) dan `BatteryCycleCount` (1) di
namespace yang sama **berhasil**. Jadi bukan soal privilege — kelas itu sendiri
yang bermasalah di unit ini (umum pada firmware Xiaomi/Redmi).

**Akibat ke desain:** jalur utama baterai **bukan** WMI, tapi
`powercfg /batteryreport /xml`. WMI hanya fallback. Kalau gw ngoding berdasarkan
dugaan awal, modul baterai bakal kosong di mesin pertama yang gw tes — mesin gw sendiri.

---

## 2. "`\\.\PhysicalDrive0` bisa dibuka untuk baca SMART"

**Dugaan:** buka handle ke physical drive, kirim `SMART_RCV_DRIVE_DATA`
(`0x0007C088`), dapat atribut SMART. Pola klasik.

**Kenyataan:** tanpa elevasi, `CreateFileW` langsung gagal.

```
\\.\PhysicalDrive0 → handle = -1, GetLastError = 2 (ERROR_FILE_NOT_FOUND)
```

Errornya menyesatkan: "file not found" padahal drive-nya ada. Yang kurang adalah
privilege, dan Windows melaporkannya sebagai error yang salah.

**Akibat ke desain:** rantai fallback storage dipaksa punya 4 tingkat, dan
`ModuleStatus::NeedsAdmin` jadi status kelas satu di UX — bukan pesan error.
Kesalahlaporan error Windows ini juga masuk ke dokumentasi, karena orang lain
pasti ketemu hal yang sama.

---

## 3. "`GetFirmwareEnvironmentVariableW` bisa baca variabel UEFI tanpa admin"

**Dugaan:** membaca variabel firmware itu read-only, jadi harusnya tidak butuh elevate.

**Kenyataan:** semua nama variabel gagal dengan kode yang sama.

```
Setup      -> 0, err 1314 (ERROR_PRIVILEGE_NOT_HELD)
Custom     -> 0, err 1314
BootOrder  -> 0, err 1314
SecureBoot -> 0, err 1314
```

Bahkan `BootOrder`, yang jelas bukan data sensitif, ditolak. Jadi ini bukan
soal izin per-variabel: **seluruh API firmware butuh `SeSystemEnvironmentPrivilege`**,
yang hanya didapat proses elevated.

**Akibat ke desain:** modul firmware **wajib** elevate, dan itu harus dijelaskan
ke user dengan alasan konkret ("untuk membaca status kunci BIOS"), bukan "jalankan
sebagai administrator" tanpa konteks. Modul ini juga harus bisa jalan dari dump
file (jalur `evsa.rs`) kalau user nggak mau elevate.

---

## 4. "Scan `0x55AA` di seluruh dump sudah cukup untuk menemukan variable store"

**Dugaan:** header variabel EDK II dimulai `StartId = 0x55AA`. Tinggal scan 12 MB
dump, filter yang field-nya masuk akal.

**Kenyataan:** nol hasil.

```python
for m in re.finditer(b'\xaa\x55', dump):   # little-endian 0x55AA
    ...
# total candidate headers: 0
```

Penyebabnya: dump ini **bukan** raw variable store. Isinya image SPI lengkap
(firmware volume + FFS + region lain), dan area NVRAM-nya terletak di offset yang
tidak bisa ditebak. Scan buta menemukan header yang tampak valid dari data acak,
atau tidak menemukan apa pun — dua-duanya tidak bisa dipercaya.

**Yang berhasil:** cari GUID store yang dikenal (`A04A27F4-DF00-4D42-B552-39511302113D`
untuk Insyde), lalu **mundur 32 byte** dari GUID ke awal header, dan validasi
field-field-nya. Hasilnya 5 header nyata:

```
0x3179E  Custom              attr=0x7  nameSize=0x0E  dataSize=0x4B0
0x33762  Setup               attr=0x7  nameSize=0x0C  dataSize=0x4B0
0x3355B  InitSetupVariable   attr=0x7  nameSize=0x24  dataSize=0x1
0xB18F5  Setup (instance 2)
0xB5460  Setup (instance 3)
```

**Akibat ke desain:** parser harus **GUID-anchored**, bukan signature-anchored.
Dan karena `Setup` muncul 3×, parser wajib mengembalikan semua instance dan
membiarkan pemanggil memilih — bukan mengambil yang pertama ketemu.

---

## 5. "Field `ManufactureDate` baterai pasti terisi di baterai OEM"

**Dugaan:** baterai original selalu melaporkan tanggal produksi, jadi tanggal
kosong = baterai aftermarket.

**Kenyataan:** baterai di mesin referensi adalah **Sunwoda (SUNW)** — pemasok OEM
Xiaomi — dengan serial `MB100000790711B10243`, tapi `ManufactureDate` kosong:

```xml
<Manufacturer>TIMI</Manufacturer>
<SerialNumber>MB100000790711B10243</SerialNumber>
<ManufactureDate></ManufactureDate>
<Chemistry>SUNW</Chemistry>
```

Kalau gw jadikan "tanggal kosong" sebagai bukti kuat aftermarket, gw bakal
menuduh baterai OEM sebagai palsu.

**Akibat ke desain:** `BAT-002` diturunkan jadi `Notice` dengan confidence `Low`,
dan **hanya** naik kalau didukung `BAT-001`. Ini contoh langsung kenapa field
`false_positive` wajib ada: hipotesis awal gw salah, dan kesalahannya ada di
dokumen ini, bukan disembunyikan.

---

## 6. "Cycle count 1 berarti baterai baru"

**Dugaan:** `CycleCount = 1` → baterai baru diganti.

**Kenyataan:** lebih rumit. Wear-nya 6,21% (44.050 / 46.968 mWh) dengan siklus 1.
Siklus 1 dengan wear 6% itu kombinasi yang tidak konsisten untuk baterai yang
benar-benar baru **maupun** untuk baterai 5 tahun yang dipakai normal.

Dua kemungkinan yang sama-sama masuk akal:
1. Baterai diganti, dan BMS-nya melaporkan siklus sejak dipasang (bukan sejak diproduksi).
2. Counter siklus di-reset, tapi wear historis tetap.

**Akibat ke desain:** `BAT-001` tidak boleh menyimpulkan "diganti". Klaimnya harus
"tidak konsisten, tanyakan ke penjual", dengan dua hipotesis disebutkan. Confidence
`Medium`, dan naik hanya kalau ada bukti fisik (label baterai).

Ini juga alasan `docs/FINDINGS.md` memisahkan **klaim** dari **kesimpulan**.

---

## 7. "Reverse engineering keyboard AK820 bakal jadi proyek portofolio yang unik"

**Dugaan (sebelum proyek ini):** keyboard AJAZZ AK820 belum ada yang di-RE untuk
Windows, jadi ini lahan kosong.

**Kenyataan:** sudah ada minimal 7 implementasi untuk VID:PID yang sama
(`0c45:8009`), termasuk yang ditulis dengan bantuan agent dan sudah jalan di
Windows: `deddroid/ak820-rs`, `prasoondev/ajazz-linux`, `Twyx22/ak820-center`,
`hcristosm/ak820-linux`, `gohv/EPOMAKER-Ajazz-AK820-Pro`, `PlexTDM/ak820`, `uzuw/...`.

**Akibat ke desain:** proyek dipivot ke `cekbekas`. Bukan karena RE keyboard
tidak layak, tapi karena "membuat yang sudah ada 7 kali" tidak menghasilkan
sesuatu yang bisa dipertanggungjawabkan sebagai karya sendiri — dan itu justru
hal pertama yang ditanya di interview.

Catatan: ini keputusan yang benar untuk portfolio, bukan penilaian bahwa proyek
orang lain buruk. Mereka menyelesaikan masalah nyata untuk diri mereka sendiri.

---

## Yang masih terbuka (belum terjawab)

Jangan dianggap selesai sampai ada jawaban yang bisa dites:

- **Apakah `Setup` di offset `0xB18F5` dan `0xB5460` benar-benar primary+backup,
  atau store berbeda?** Butuh cek field `State` dan `TimeStamp`, dan dump kedua
  untuk membandingkan. Belum dikerjakan.
- **Apakah offset flag password di `Setup` (Insyde) konsisten antar versi BIOS?**
  Di mesin referensi BIOS `RMATG5B1P0305`. Belum diverifikasi di versi lain —
  jadi `FIR-001` di v1 hanya melaporkan status, tidak membaca offset tertentu.
- **Seberapa andal deteksi phantom repeat di keyboard yang berbeda?** Butuh
  minimal 5 rekaman dari keyboard berbeda (2 rusak, 3 sehat) sebelum ambangnya
  bisa dipercaya. Saat ini baru 1 rekaman.
- **Apakah SMART NVMe bisa dibaca tanpa `smartctl` di semua vendor?** Diuji
  hanya pada SanDisk SATA di mesin referensi. NVMe belum.

---

## Aturan untuk entri berikutnya

Kalau menambah entri di sini, wajib menyertakan:
1. Dugaan awal, ditulis sebagai kalimat yang bisa salah.
2. Output nyata (command + hasil), bukan ringkasan.
3. Perubahan desain yang dipicu oleh koreksi itu.

Tanpa ketiganya, ini cuma catatan harian — bukan bukti bahwa proyeknya diperiksa.
