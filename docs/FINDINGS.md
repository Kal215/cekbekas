# FINDINGS.md — Katalog anomali yang dideteksi `cekbekas`

Dokumen ini adalah **spesifikasi produk**, bukan dokumentasi implementasi.
Setiap anomali di sini harus punya empat hal sebelum boleh masuk kode:

| Field | Arti | Kenapa wajib |
|---|---|---|
| **Klaim** | Kalimat yang bisa dibaca orang non-teknis | Ini yang dipakai pembeli saat nego |
| **Bukti** | Sumber data mentah yang mendukung klaim | Tanpa ini, klaim = fitnah |
| **Cara verifikasi manual** | Langkah yang bisa diulang pembeli/penjual tanpa aplikasi | **Ini pembeda utama dari tool lain** |
| **Risiko positif palsu** | Kondisi sah yang bisa memicu klaim yang sama | Menentukan tingkat keyakinan |

**Aturan mati:** tidak ada finding tanpa `how_to_verify`. Kalau sebuah anomali hanya
bisa dibuktikan oleh aplikasi kita sendiri, itu bukan temuan — itu iklan.

---

## 0. Model data

```
Finding {
    id:            &'static str,      // "BAT-001"
    severity:      Info | Notice | Warn | Critical
    claim:         String,            // bahasa manusia, 1 kalimat
    evidence:      Vec<Evidence>,     // sumber + nilai mentah + lokasi
    confidence:    Low | Medium | High
    how_to_verify: String,            // langkah manual, bisa dijalankan siapa pun
    false_positive: String,           // kondisi sah yang menghasilkan klaim sama
    escalate_if:   Vec<&'static str>, // finding lain yang menaikkan keyakinan
}
```

Tiga tingkat keyakinan, dan **tidak boleh dipromosikan tanpa bukti tambahan**:

- **High** — satu sumber otoritatif + konsisten dengan minimal satu sumber lain.
- **Medium** — satu sumber, tanpa pembanding. Cukup untuk "tanya penjual".
- **Low** — inferensi (mis. pola tanggal). Hanya untuk "periksa lebih lanjut".

Severity mapping ke keputusan pembeli:

| Severity | Arti praktis |
|---|---|
| `Critical` | Mundur, kecuali harga turun drastis |
| `Warn` | Nego, atau minta komponen diganti dulu |
| `Notice` | Catat, tapi bukan deal-breaker |
| `Info` | Konteks, untuk laporan |

---

## 1. BATERAI — `BAT-*`

Sumber: `powercfg /batteryreport /xml` (tanpa admin), fallback `root\WMI`
(`BatteryStaticData`, `BatteryFullChargedCapacity`, `BatteryCycleCount`).

> Catatan lapangan: di mesin referensi (RedmiBook 15), `BatteryStaticData` **gagal**
> dengan `Generic failure` walau tanpa admin. Jalur `batteryreport /xml` justru
> berhasil penuh. Ini alasan fallback chain wajib, bukan opsional.

### BAT-001 — Baterai kemungkinan sudah diganti
- **Klaim:** "Baterai di laptop ini bukan baterai aslinya, atau penghitung siklusnya pernah di-reset."
- **Bukti:** `CycleCount` rendah **tidak konsisten** dengan `WearLevel` dan umur perangkat.
- **Rumus awal:** `expected_cycles ≈ umur_tahun × 250`; jika
  `CycleCount < 0.2 × expected_cycles` **dan** `WearLevel > 3%` → anomali.
- **Verifikasi manual:**
  1. `powercfg /batteryreport` → buka HTML, catat *Design Capacity*, *Full Charge Capacity*, *Cycle Count*.
  2. Bandingkan dengan tanggal BIOS (`wmic bios get releasedate`) dan tanggal instal Windows (`systeminfo`).
  3. Buka penutup bawah, cek label baterai: part number, tanggal produksi, dan apakah ada bekas lem/stiker toko.
- **Risiko positif palsu:** laptop yang memang jarang dipakai tanpa baterai (selalu di charger), atau baterai baru diganti resmi (justru bagus — tapi harus diungkap penjual).
- **Naikkan keyakinan bila bersama:** `BAT-002`, `BAT-003`, `IDN-001`.

### BAT-002 — Tanggal produksi baterai tidak terbaca
- **Klaim:** "Baterai tidak melaporkan tanggal produksi — pola umum BMS aftermarket."
- **Bukti:** `ManufactureDate` kosong **padahal** `Manufacturer` dan `SerialNumber` terisi.
- **Verifikasi manual:** di `batteryreport` XML/HTML, lihat field *Manufacture Date*. Baterai OEM hampir selalu mengisi ini.
- **Risiko positif palsu:** firmware OEM tertentu memang tidak mengisi field ini (mis. beberapa unit Xiaomi/Redmi). Karena itu severity maksimum `Notice`, kecuali didukung `BAT-001`.

### BAT-003 — Wear level di luar pola normal untuk kelas perangkat
- **Klaim:** "Kapasitas baterai tinggal X% dari desain."
- **Bukti:** `FullChargeCapacity / DesignCapacity`.
- **Ambang:** `< 70%` → `Warn`; `< 55%` → `Critical`.
- **Verifikasi manual:** sama dengan `BAT-001` langkah 1. Angka ini juga muncul di *Windows Settings → System → Power & battery*.
- **Risiko positif palsu:** kalibrasi BMS melenceng (bisa dipulihkan dengan 2–3 siklus penuh).

### BAT-004 — Full charge melebihi design capacity
- **Klaim:** "Baterai melaporkan kapasitas lebih besar dari desain pabrik — indikasi BMS tidak original atau kalibrasi rusak."
- **Bukti:** `FullChargeCapacity > DesignCapacity × 1.02`.
- **Verifikasi manual:** lihat dua angka yang sama di laporan `powercfg`.
- **Risiko positif palsu:** beberapa BMS memang melaporkan sedikit di atas desain saat sel baru.

### BAT-005 — Ada lompatan kapasitas di riwayat (baterai diganti pada tanggal tertentu)
- **Klaim:** "Kapasitas baterai naik mendadak pada [tanggal] — tanda penggantian."
- **Bukti (dua pemicu, keyakinan berbeda):**
  1. `<HistoryEntry BatteryChanged="1">` — ini **catatan Windows sendiri**, bukan inferensi. Langsung `Warn` dengan keyakinan `High`.
  2. Lonjakan FCC antar entri riwayat `> 8%` — ini **inferensi**. `Notice` dengan keyakinan `Medium`, disertai tanggal puncaknya.
- **Verifikasi manual:** buka bagian *Battery capacity history* di HTML report, lihat kolom FULL CHARGE CAPACITY dari entri ke entri. Untuk pemicu 1, bandingkan juga dengan tanggal di *Battery usage*.
- **Risiko positif palsu:** kalibrasi ulang BMS juga bisa memunculkan lompatan naik.
- **Ambang 8%:** dipilih karena kalibrasi BMS menggeser kapasitas laporan sebesar 2–5%. Di bawah 8%, lonjakan tidak bisa dibedakan dari kalibrasi.
- **Catatan fixture:** mesin referensi punya 30 entri riwayat dengan swing 6,43% (min 43.293 / max 46.269 mWh) dan **semua** `BatteryChanged="0"`. Jadi pemicu 2 sengaja **tidak** menyala di sana — itu perilaku yang benar, bukan bug.

### BAT-006 — Runtime nyata jauh di bawah kapasitas yang dilaporkan
- **Klaim:** "Baterai bilang sehat, tapi daya tahan nyatanya cuma X jam."
- **Bukti:** laju daya terukur dari blok `<EnergyDrains>` — `(start_charge − end_charge) / durasi`, diambil **median** semua sesi DC yang valid (≥300 detik, ≥1% kapasitas, 500–120.000 mW). Runtime = kapasitas penuh / laju median.
- **Verifikasi manual:** bagian *Battery usage* / *Energy drains* di report HTML, atau uji 30 menit pemakaian nyata.
- **Risiko positif palsu:** beban kerja berbeda; ini indikator, bukan bukti.
- **Koreksi (2026-12-11):** versi pertama aturan ini memakai blok `<RuntimeEstimates>`. Blok itu **proyeksi, bukan pengukuran** — pada mesin referensi ia melaporkan `ActiveRuntime = P16DT7H54M39S` (16 hari) untuk baterai 44 Wh, yang mustahil. Sudah diganti ke `<EnergyDrains>` yang berisi sesi terukur nyata.
- **Ambang:** menyala bila runtime terhitung < 1,5 jam **dan** laju median < 20 W. Syarat kedua mencegah positif palsu dari sesi benchmarking/rendering yang memang menghabiskan baterai cepat.

---

## 2. STORAGE — `STO-*`

Sumber: SMART via NVMe `IOCTL_STORAGE_QUERY_PROPERTY` / ATA `SMART_RCV_DRIVE_DATA`,
fallback `smartctl.exe` (bundled), fallback `Get-StorageReliabilityCounter` (butuh admin).

> Catatan lapangan di mesin referensi: `Get-StorageReliabilityCounter` → **PermissionDenied**
> tanpa elevate; `\\.\PhysicalDrive0` → `ERROR_FILE_NOT_FOUND` karena proses belum elevated;
> `smartctl` tidak terpasang. Artinya: **identitas drive selalu bisa dibaca**
> (`Win32_DiskDrive`), **kesehatan drive butuh elevasi**. Ini harus tercermin di UX
> (badge "butuh admin" per modul), bukan disembunyikan.

### STO-001 — Ada sektor yang sudah dialokasi ulang / pending
- **Klaim:** "SSD/HDD sudah punya sektor rusak. Data berisiko."
- **Bukti:** SATA attr `5` (Reallocated_Sector_Ct) `> 0`, attr `197` (Current_Pending_Sector) `> 0`; NVMe `Media and Data Integrity Errors > 0`.
- **Severity:** `Critical` jika pending > 0, `Warn` jika reallocated > 0.
- **Verifikasi manual:** CrystalDiskInfo / `smartctl -a`, lihat baris yang sama. Bandingkan angka mentah, bukan cuma status "Good".
- **Risiko positif palsu:** sangat rendah. Ini salah satu finding paling bisa dipercaya.

### STO-002 — Umur pakai tidak konsisten dengan klaim penjual
- **Klaim:** "SSD sudah dipakai X jam (≈ Y tahun pemakaian aktif), bukan 'jarang dipakai'."
- **Bukti:** `Power_On_Hours` (attr 9) atau NVMe `Power On Hours`.
- **Rumus:** `tahun_aktif ≈ hours / (8 × 250)`.
- **Verifikasi manual:** CrystalDiskInfo → *Power On Hours*.
- **Risiko positif palsu:** laptop yang menyala terus sebagai desktop pengganti.

### STO-003 — Penghitung tulis ter-reset / tidak wajar
- **Klaim:** "Total data tertulis terlalu kecil untuk perangkat seusia ini — counter kemungkinan di-reset."
- **Bukti:** `Total_LBAs_Written × 512` dibanding `Power_On_Hours`; rasio `< 1 GB/jam` pada drive lama.
- **Verifikasi manual:** `smartctl -A` → attr 241 (SATA) atau `Data Units Written` (NVMe).
- **Risiko positif palsu:** perangkat yang benar-benar idle (server standby).

### STO-004 — Kapasitas drive di luar konfigurasi pabrik
- **Status:** ✅ jalan tanpa admin (identitas drive, bukan SMART)
- **Klaim:** "Drive terpasang 128 GB, sementara seri ini dijual pabrik dengan 256 atau 512 GB."
- **Bukti:** `Win32_DiskDrive.Model`/`Size` → kapasitas GB desimal, dibandingkan dengan
  tabel konfigurasi pabrik yang dikurasi manual per seri (`rules/storage.rs`,
  `FACTORY_TABLE`). Setiap entri tabel mencantumkan **URL sumber** dan **tanggal kurasi**,
  dan keduanya ikut tercetak di blok bukti supaya pembaca bisa memeriksa ulang.
- **Verifikasi manual:** buka halaman spesifikasi resmi seri tersebut, cari bagian
  Storage; lalu buka penutup bawah laptop dan baca label fisik drive. Struk/kotak asli
  adalah bukti terkuat bila masih ada.
- **Risiko positif palsu:** varian regional sering tidak terdokumentasi di halaman resmi;
  pemilik sebelumnya bisa mengganti drive sendiri, dan itu penggantian yang sah. Karena
  itu temuan ini berstatus `Notice`, bukan `Warn`, dan tidak pernah menjadi dasar
  menuduh curang.
- **Kenapa kapasitas, bukan merek:** pabrik memakai beberapa pemasok (SanDisk, Samsung,
  Lite-On, WD) untuk seri yang sama, jadi "merek X bukan merek pabrik" tidak bisa
  dipertahankan. Kapasitas **dan** bus ditetapkan di halaman spesifikasi, sehingga
  keduanya bisa diverifikasi pihak ketiga. Klaim yang lebih lemah tapi jujur lebih
  berharga daripada klaim kuat yang tidak bisa dibuktikan.
- **Kenapa `Notice`, bukan `Warn`:** drive 128 GB di unit yang dijual dengan 256 GB
  adalah pola refresh penjual, tetapi juga bisa berarti pemilik lama sengaja memilih
  drive lebih kecil. Keyakinan `Medium` hanya diberikan saat kapasitas **lebih kecil**
  dari konfigurasi terkecil; kapasitas besar yang tak terdokumentasi (mis. upgrade 1 TB)
  mendapat `Low`, karena itu justru ciri upgrade yang sah.

### STO-005 — Drive kelas rendah dipasang di unit yang dijual sebagai premium
- **Status:** ⛔ sengaja **belum** diimplementasikan
- **Alasan:** klaim ini butuh data `DRAM`/`MAP` per model yang tidak tersedia dari WMI
  dan tidak bisa diverifikasi pihak ketiga dari unit yang diperiksa. Yang bisa dikatakan
  jujur tentang `SanDisk X600` di unit ini adalah bahwa ia memakai `nCache 2.0` (SLC
  cache) dan bukan `DRAM` — tapi itu fakta dari datasheet pabrik, bukan hasil pengukuran.
  Menjadikannya temuan berarti mengklaim lebih dari yang diperiksa.
- **Yang dibutuhkan agar bisa jujur:** tabel kelas drive per model dengan sumber
  datasheet, plus cara membaca model drive dengan andal. Sampai keduanya ada, aturan ini
  tidak ditulis — tabel yang dikarang dari ingatan menghasilkan tuduhan yang terdengar
  meyakinkan, dan itu lebih berbahaya daripada tidak ada tabel.

---

## 3. FIRMWARE / BIOS — `FIR-*`

Sumber: `GetFirmwareEnvironmentVariableW` (butuh admin), `Win32_BIOS`, `Confirm-SecureBootUEFI`
(butuh admin), parsing EVSA dari dump.

> Catatan lapangan: tanpa elevasi, `GetFirmwareEnvironmentVariableW` → **err 1314**
> (`ERROR_PRIVILEGE_NOT_HELD`) dan `Confirm-SecureBootUEFI` → *Access was denied*.
> Modul ini **wajib** minta elevate, dan harus menjelaskan kenapa.

### FIR-001 — BIOS terkunci password supervisor/user
- **Klaim:** "BIOS unit ini terkunci password. Lu nggak akan bisa ubah setting firmware, dan itu masalah kalau mau install OS atau ganti boot mode."
- **Bukti:** flag password di variable `Setup` (Insyde: GUID `A04A27F4-DF00-4D42-B552-39511302113D`) atau keberadaan variable password vendor; dikuatkan oleh `Setup` yang read-only.
- **Severity:** `Critical` untuk pembeli (alasan paling sah untuk mundur).
- **Verifikasi manual:** masuk BIOS (F2/Del saat boot), coba buka menu Security → apakah diminta password? Coba ubah satu setting lalu simpan (F10) → apakah ditolak?
- **Risiko positif palsu:** hampir nol. Ini biner: terkunci atau tidak.
- **Catatan etika:** tool **hanya mendeteksi**. Tidak ada fitur membuka/menghapus password di repo ini.

### FIR-002 — Secure Boot mati / key sudah dihapus (indikasi ex-refurbish)
- **Klaim:** "Secure Boot tidak aktif dan key-nya kosong — pola unit yang pernah di-reset pabrik/toko."
- **Bukti:** `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` = 0 (DWORD), `SetupMode` = 1, `PK` tidak ada.
- **Verifikasi manual:** `msinfo32` → *Secure Boot State*; atau masuk BIOS → tab Security.
- **Risiko positif palsu:** banyak pengguna sengaja mematikan untuk Linux/dual-boot.
- **Koreksi (2026-12-11):** dokumentasi awal menyatakan aturan ini **butuh admin** karena `Confirm-SecureBootUEFI` ditolak ("Unable to set proper privileges"). Itu keliru: status Secure Boot juga dicatat Windows di registry dan **bisa dibaca tanpa elevasi** — sudah diverifikasi di mesin referensi (nilainya `0`). Yang tetap butuh admin hanyalah keberadaan `PK`, yang dibaca lewat NVRAM (`Get-SecureBootUEFI -Name PK`) dan tidak disimpan di registry. Karena itu implementasi memakai tiga keadaan: (0 + PK hilang) = `Warn`, (0 + PK ada) = `Notice`, (0 + PK tidak terbaca) = `Notice` dengan klaim eksplisit bahwa hal itu tidak bisa disimpulkan.

### FIR-003 — Tanggal BIOS terlalu tua untuk model yang diklaim
- **Klaim:** "BIOS versi [x], rilis [tahun]. Model ini dirilis [tahun]. Kemungkinan unit stok lama atau board ganti."
- **Bukti:** `Win32_BIOS.ReleaseDate`, `SMBIOSBIOSVersion`, `Win32_BaseBoard.Product`.
- **Verifikasi manual:** `wmic bios get releasedate,smbiosbiosversion`; bandingkan dengan halaman driver resmi pabrikan.
- **Risiko positif palsu:** pabrikan memang jarang merilis update BIOS.

### FIR-004 — Firmware bukan versi terakhir untuk model ini
- **Klaim:** "Ada update BIOS lebih baru; unit ini belum di-update."
- **Bukti:** versi terpasang vs tabel versi terakhir (kurasi manual per model).
- **Risiko positif palsu:** update terbaru bisa bermasalah; bukan selalu berarti buruk.

### FIR-005 — UUID/SMBIOS tidak wajar
- **Klaim:** "UUID sistem kosong atau generik — board kemungkinan sudah diganti atau firmware di-flash ulang."
- **Bukti:** `Win32_ComputerSystemProduct.UUID` = semua nol / semua F / sama dengan pola default.
- **Verifikasi manual:** `wmic csproduct get uuid`.
- **Risiko positif palsu:** whitebox/rakitan memang sering begitu.

---

## 4. IDENTITAS & KONSISTENSI — `IDN-*`

Sumber: `Win32_ComputerSystem`, `Win32_BaseBoard`, `Win32_SystemEnclosure`,
`Win32_PhysicalMemory`, `Win32_Processor`, `SoftwareLicensingService`.

### IDN-001 — Windows di-install ulang setelah sekian lama
- **Klaim:** "Windows baru dipasang [tanggal]; BIOS dari [tanggal]. Unit ini sudah di-refresh penjual."
- **Bukti:** `Win32_OperatingSystem.InstallDate` vs `Win32_BIOS.ReleaseDate`.
- **Severity:** `Info` (normal untuk reseller), tapi **jadi penting** bila digabung `BAT-001`/`STO-004`: pola "unit di-refresh untuk dijual".
- **Verifikasi manual:** `systeminfo` → *Original Install Date*; `systeminfo` → *BIOS Version*.

### IDN-002 — Serial number placeholder
- **Klaim:** "Serial number sistem masih placeholder pabrik — board kemungkinan diganti."
- **Bukti:** nilai seperti `To be filled by O.E.M.`, `Default string`, `System Serial Number`, `0123456789`, `None`, `N/A`, `Invalid`, `Unknown`.
- **Verifikasi manual:** cocokkan dengan stiker di bodi bawah laptop.
- **Catatan implementasi:** serial **kosong** tidak dianggap placeholder. Kosong berarti "tidak terbaca" — menuduh board diganti berdasarkan field yang tidak terbaca adalah kesalahan yang justru paling sering dilakukan tool diagnosa lain.
- **Severity:** `Warn`, keyakinan `Medium`, naik bila `IDN-004`/`FIR-005` ikut muncul.

### IDN-003 — Serial di software ≠ serial di bodi
- **Klaim:** "Serial di sistem beda dengan yang tertera di bodi — board atau casing sudah ditukar."
- **Bukti:** `Win32_BIOS.SerialNumber` / `Win32_BaseBoard.SerialNumber` vs input manual pengguna (foto stiker).
- **Verifikasi manual:** foto stiker bawah + `wmic bios get serialnumber`.
- **Catatan:** butuh input manusia — jangan pernah menebak. **Belum diimplementasikan** karena alasan itu.

### IDN-004 — Model string tidak konsisten antar field
- **Klaim:** "Nama model di sistem tidak cocok dengan SKU/baseboard."
- **Bukti:** `Win32_ComputerSystem.Model` vs `SystemSKUNumber` vs `Win32_BaseBoard.Product`.
- **Verifikasi manual:** `wmic computersystem get model,manufacturer`; `wmic baseboard get product`.
- **Catatan implementasi:** SKU dan baseboard yang **sepakat** satu sama lain dianggap normal walau namanya beda dari nama pemasaran model. Pabrikan memang memakai kode board internal yang tidak muncul di nama model, dan menuduh berdasarkan itu akan menghasilkan positif palsu hampir setiap kali.

### IDN-005 — RAM tidak sesuai konfigurasi pabrik
- **Klaim:** "Unit ini seharusnya dual-channel X GB; yang terpasang cuma 1 keping Y GB."
- **Bukti:** jumlah modul (`Win32_PhysicalMemory`) vs jumlah slot (`Win32_PhysicalMemoryArray.MemoryDevices`), ditambah kapasitas total dan `DeviceLocator`.
- **Verifikasi manual:** Task Manager → Memory → *Slots used*; atau `wmic memorychip get capacity,speed,partnumber,banklabel`.
- **Risiko positif palsu:** varian memang dijual single-channel.
- **Severity:** `Notice` dengan keyakinan `High` — dua kelas WMI berbeda (kemampuan platform vs isi terpasang) yang sepakat, jadi tidak bisa dijelaskan oleh salah baca satu sumber.

### IDN-006 — RAM lebih lambat dari spesifikasi seri
- **Klaim:** "RAM berjalan di [x] MT/s, spek seri ini [y] MT/s."
- **Bukti:** `Win32_PhysicalMemory.Speed` / `ConfiguredClockSpeed` vs spek CPU/platform.
- **Verifikasi manual:** Task Manager → Memory → *Speed*.
- **Catatan implementasi:** hanya menyala di bawah 2400 MT/s (ambang DDR4 konservatif), dan **hanya `Info`** dengan keyakinan `Low`. RAM yang berjalan di JEDEC default tanpa XMP adalah hal normal, bukan cacat.

### IDN-007 — Lisensi Windows tidak aktif / key tidak ada
- **Klaim:** "Tidak ada OEM key tertanam dan Windows tidak aktif — lisensi kemungkinan dicabut."
- **Bukti:** `OA3xOriginalProductKey` kosong + status aktivasi.
- **Verifikasi manual:** `slmgr /dlv`, Settings → Activation.
- **PENTING:** key adalah **data sensitif** — hanya status ada/tidak, **jangan pernah** ditampilkan atau disimpan default. Implementasi memeriksa `([bool](OA3xOriginalProductKey))` di dalam PowerShell, sehingga nilai key tidak pernah keluar dari proses itu; ada test yang memastikan tidak satu pun field bukti memuat nilai berbentuk key.

---

## 5. KEYBOARD & INPUT — `KEY-*`

Sumber: Raw Input (`WM_INPUT`) per scancode, timestamp QPC. **Tidak butuh admin.**

Ini modul yang paling unik: tidak ada tool gratis yang memeriksa *pola* input, mereka
cuma menampilkan "keyboard OK" setelah semua tombol ditekan sekali.

### KEY-001 — Repeat tanpa keyup (phantom repeat)
- **Klaim:** "Ada tombol yang menghasilkan karakter berulang tanpa ditekan berulang — kerusakan matriks/keyboard."
- **Status:** ✅ jalan (`crates/cekbekas-core/src/rules/input.rs`, `rules::input::check_phantom_repeat`).
- **Bukti:** rangkaian `KeyDown` scancode sama ≥ 3× tanpa `KeyUp` di antaranya, seluruhnya dalam jendela < 300 ms **dan** rata-rata interval antar-keydown < 25 ms. Dua syarat terakhir yang membedakannya dari auto-repeat sah: Windows memakai jeda awal ~500 ms lalu ulangan ~30 cps (≈33 ms), jadi auto-repeat tidak akan pernah punya rata-rata < 25 ms.
- **Verifikasi manual:** ketik satu kalimat panjang di Notepad; cari karakter dobel (`yyyyy`, `DDDDD`). Ulangi 3×. Atau jalankan `cekbekas input --record --seconds 20` lalu baca laporan.
- **Risiko positif palsu:** auto-repeat saat tombol **ditahan** (dibedakan lewat interval, lihat di atas); makro/remapper seperti AutoHotkey dan software gaming keyboard yang mengirim ulang keydown rapat; keyboard virtual/emulator.
- **Data referensi:** `fixtures/keyboard-phantom-trace.txt` — **sintetis**, bukan rekaman unit mana pun. Lihat kepala file untuk apa yang diklaim dan apa yang tidak. Rekaman asli tidak bisa diambil karena keyboard internal unit referensi sedang dinonaktifkan (`i8042prt Start=4`, butuh reboot untuk mengaktifkan kembali).
- **Catatan jujur:** aturan ini **belum pernah** diuji pada kerusakan fisik nyata. Yang terverifikasi: (a) fixture sintetis menyala, (b) rekaman 124 kejadian dari keyboard eksternal yang sehat tidak menyala, (c) auto-repeat sah 30 cps tidak menyala. Kalau nanti ada rekaman jari sungguhan dari keyboard rusak, ganti fixture ini dan perbarui catatan ini.

### KEY-002 — Latensi tombol outlier
- **Klaim:** "Sebagian tombol butuh [x] ms lebih lama — membran mulai aus."
- **Bukti:** distribusi `keydown → keyup` dan `keydown → keydown` per scancode; outlier > 3σ.
- **Verifikasi manual:** rasakan sendiri; bandingkan tombol yang sama di keyboard eksternal.

### KEY-003 — Ghosting pada klaster tertentu
- **Klaim:** "Kombinasi tombol di area [x] tidak terdaftar bersamaan — matriks keyboard bermasalah."
- **Bukti:** tekan 3–4 tombol di klaster yang sama, hitung scancode yang hilang.
- **Verifikasi manual:** uji dengan situs keyboard tester, tekan kombinasi diagonal.

### KEY-004 — Tombol mati
- **Klaim:** "Sebagian besar tombol wajib tidak pernah mengirim scancode — kemungkinan area matriks putus, atau layout bukan QWERTY."
- **Status:** ✅ jalan, **hanya pada sesi terpandu** (`--guided`).
- **Bukti:** daftar 29 tombol wajib (26 huruf + spasi + Enter + Backspace) tidak pernah muncul di trace; temuan hanya dibuat bila yang hilang ≥ setengah daftar.
- **Kenapa ambangnya setengah, bukan satu:** satu-dua tombol yang tidak muncul di sesi 20 detik masih wajar (orang memang tidak mengetik `Z`). Yang menandakan matriks putus adalah hilangnya area besar sekaligus.
- **Kenapa bukan `Warn`:** ketiadaan bukti bukan bukti kerusakan. Kalimat temuan sengaja menyebut "kemungkinan" dan menyertakan daftar tombolnya supaya pembaca bisa memeriksa sendiri.
- **Verifikasi manual:** buka keyboard tester online, tekan tombol yang dilaporkan, bandingkan dengan keyboard USB eksternal.
- **Risiko positif palsu:** sesi terlalu pendek; layout non-QWERTY (AZERTY/Dvorak) memetakan scancode ke huruf berbeda sehingga daftar wajib tidak berlaku.
- **Catatan penting:** aturan ini **sengaja diam** pada sesi bebas (`InputTrace.guided == false`). Rekaman pertama proyek ini (52 kejadian, sesi bebas) sempat memicu 21 dari 29 tombol "hilang" hanya karena orangnya tidak mengetik huruf-huruf itu — itu salah tuduh yang sistematis, bukan temuan.

---

## 6. Aturan korelasi (yang bikin keyakinan naik)

Satu finding = satu dugaan. **Beberapa finding yang saling menguatkan = kesimpulan.**
Ini bagian yang tidak ada di tool mana pun, dan justru ini inti produknya.

| Pola | Kesimpulan | Keyakinan |
|---|---|---|
| `BAT-001` + `BAT-002` + `IDN-001` | Baterai aftermarket dipasang saat unit di-refresh untuk dijual | High |
| `STO-004` + `IDN-005` + `IDN-001` | Drive bukan konfigurasi pabrik + slot RAM kosong + OS di-refresh | High |
| `BAT-001` + `IDN-001` | Pola 'unit di-refresh penjual' | Medium |
| `FIR-002` + `IDN-001` | Secure Boot mati pada unit yang OS-nya baru diinstal ulang | Medium |
| `KEY-001` + `KEY-004` | Dua gejala keyboard berbeda = kerusakan matriks fisik | Medium |
| `IDN-002` + `FIR-005` + `IDN-004` | Board sudah diganti (bukan board asli unit) | Medium–High |
| `BAT-003` + `BAT-006` | Baterai aus nyata, bukan cuma angka | High |

Aturan agregasi: `overall_confidence = max(individual) + 1 tingkat` bila ≥ 2 finding
dari **sumber berbeda** sepakat. Tidak pernah lebih dari `High`.

### Tiga pola yang dihapus, dan kenapa

Versi pertama tabel ini memuat `STO-004`+`STO-002`+`IDN-001`, `FIR-001`+`FIR-002`,
dan `KEY-001`+`KEY-003`. Ketiganya **mustahil cocok**:

| Pola lama | Kenapa mustahil |
|---|---|
| `STO-004` + `STO-002` | `STO-002` membaca `Power_On_Hours` dari SMART — butuh admin, dan `run` tidak pernah jalan sebagai admin |
| `FIR-001` + `FIR-002` | `FIR-001` membaca NVRAM lewat `GetFirmwareEnvironmentVariableW` — ditolak `err 1314` tanpa elevasi |
| `KEY-001` + `KEY-003` | `KEY-003` (ghosting) **belum pernah ditulis** |

Pola yang menyebut aturan yang tidak ada bukan cuma tidak berguna — ia membuat
dokumentasi menjanjikan kesimpulan yang tidak akan pernah muncul di laporan.
Penggantinya dipilih dari aturan yang benar-benar bisa dihasilkan **tanpa admin**,
supaya pola itu menyala di pemeriksaan biasa (`cekbekas run`), bukan hanya di
pemeriksaan berhak admin yang belum ada.

Dijaga oleh test `every_pattern_id_is_producible` di `correlate.rs`: setiap ID di
setiap pola wajib ada di `correlate::PRODUCIBLE`. Menambah pola dengan ID yang
belum diimplementasikan akan gagal di test, bukan diam-diam jadi kode mati.

### `escalate_if` sempat jadi field mati

`Finding` punya field `escalate_if` ("finding lain yang menaikkan keyakinan") yang
diisi **13 aturan**. Sampai commit ini, tidak ada satu pun kode yang membacanya:
kenaikan keyakinan yang dijanjikan dokumentasi tidak pernah terjadi.

Sekarang `correlate::apply_escalations` memanggilnya dari `Report::new`. Saat
dinyalakan, langsung muncul bug kedua yang selama ini tersembunyi: `BAT-001` dan
`BAT-002` saling menyebut di `escalate_if` padahal keduanya membaca sumber yang
sama (`powercfg-xml`), sehingga `BAT-002` naik dari `low` ke `medium` tanpa satu
pun bukti tambahan. Dua temuan yang membaca sensor yang sama bukan dua bukti.

Perbaikannya: pemicu harus menyumbang **minimal satu sumber yang belum ada** di
finding yang dinaikkan. Dijaga dua test —
`same_source_findings_cannot_escalate_each_other` (tidak boleh naik) dan
`different_source_trigger_still_escalates` (harus naik).

---

## 7. Yang TIDAK bisa dideteksi (jangan pernah diklaim)

Daftar ini wajib tampil di laporan, karena kejujuran di sini yang membedakan produk
ini dari "aplikasi ajaib".

- **Kerusakan fisik yang tidak dilaporkan sensor:** retak halus, engsel longgar, bodi bekas bongkar, sekrup hilang, layar berbayang.
- **Dead pixel / backlight bleed** — butuh tes visual, bukan sensor.
- **Baterai "drop"** (mati mendadak di 30%) — butuh uji beban 1–2 jam.
- **Thermal throttling** — butuh stress test, hasilnya bergantung suhu ruangan.
- **Riwayat servis** — tidak ada di sistem, hanya bisa dari dokumen penjual.
- **Unit curian / blacklist** — tidak ada API publik yang bisa diandalkan.
- **Kerusakan yang disembunyikan software** (driver dimodifikasi, sensor dipalsukan).
- **Kualitas layar** (panel diganti TN dari IPS) — hanya bisa dari nomor panel + datasheet, sering tidak terbaca.

Tool yang mengklaim bisa mendeteksi hal-hal di atas **berbohong**, dan itu justru
alasan tool gratis yang ada menulis "hasilnya bukan vonis final".

Kita lebih tegas dari itu: **kita sebut spesifik apa yang tidak dicek**, bukan
melempar disclaimer umum.

---

## 8. Kasus referensi: RedmiBook 15 (mesin penulis)

Data nyata yang dipakai sebagai fixture, dan sebagai demo utama:

| Sumber | Nilai | Arti |
|---|---|---|
| `Win32_BIOS.ReleaseDate` | 2021-05-21 | BIOS generasi awal |
| `Win32_BIOS.SMBIOSBIOSVersion` | RMATG5B1P0305 | versi terpasang |
| `Win32_OperatingSystem.InstallDate` | 2026-08-30 | OS baru di-refresh |
| `Battery.DesignCapacity` | 46.968 mWh | desain |
| `Battery.FullChargeCapacity` | 44.050 mWh | health 93,79%, wear 6,21% |
| `Battery.CycleCount` | 1 | **tidak wajar** untuk unit 5 tahun |
| `Battery.Chemistry` | SUNW (Sunwoda) | OEM, bukan aftermarket generik |
| `Battery.ManufactureDate` | *(kosong)* | mencurigakan |
| `Win32_DiskDrive.Model` | SanDisk SD9SN8W128G1102 | SATA, 128 GB |
| `Win32_DiskDrive.SerialNumber` | 194003464602 | identitas drive |
| `Keyboard` | phantom repeat `yyyyy`/`DDDDD` | kerusakan matriks |

Hasil **nyata** dari `cekbekas run --age-years 5.5` pada mesin ini (ditempel apa
adanya, 2026-12-11):

```
[battery]  ok
  [WARN] BAT-001 (medium)  1 siklus vs umur 5.5 thn (wajar ~1375); kapasitas turun 3.01%
  [NOTE] BAT-002 (low)     tanggal produksi baterai kosong walau produsen terisi
[identity] ok
  [NOTE] IDN-001 (medium)  Windows diinstal ulang 63 bulan setelah BIOS dirilis
  [NOTE] IDN-005 (high)    hanya 1 dari 2 slot RAM terisi (8 GiB, single-channel)
[storage]  partial
  drive: SanDisk SD9SN8W128G1102 128 GB SATA
  [NOTE] STO-004 (medium)  kapasitas 128 GB di luar konfigurasi pabrik (256 atau 512 GB)
```

`[storage] partial` — bukan `ok` — karena SMART tidak terbaca tanpa admin. Yang
diperiksa hanya identitas drive, dan laporan mengatakannya terus terang.

Perhatikan yang **tidak** muncul: `FIR-001` (BIOS terkunci) tidak bisa diperiksa
tanpa admin, dan `[input]` ditandai `needs-session` karena uji keyboard tidak
butuh privilege sama sekali — ia butuh manusia yang mengetik selama beberapa
detik. Dulu `run` melaporkannya sebagai `needs-admin`, dan itu menyesatkan:
pembaca yang menuruti label itu akan menjalankannya sebagai administrator lalu
tetap tidak mendapat apa pun. Sekarang statusnya punya alasan sendiri.
Contoh "hasil yang diharapkan" yang dulu ada di bagian ini menyebut `FIR-001` dan
`KEY-001` sebagai temuan kritis — itu **salah** dan sudah diganti dengan keluaran
nyata di atas. Dokumen yang menjanjikan temuan yang belum bisa dihasilkan tool
adalah bentuk kebohongan yang paling mudah dibongkar saat interview.

`KEY-001` pada keyboard internal unit ini memang gejala nyata (`yyyyy`, `DDDDD`),
tetapi aturannya belum pernah diuji pada rekaman jari sungguhan dari keyboard itu
— lihat catatan jujur di §5.

Ini **bukan** simulasi. Semua angka di atas dibaca dari mesin nyata, dan semua
temuan bisa diverifikasi ulang dengan `powercfg`, `wmic`, dan Notepad.

---

## 9. Status implementasi & urutan kerja

Per 2026-12-11, yang **sudah jalan dan teruji di mesin nyata**:

| Finding | Status | Catatan |
|---|---|---|
| `BAT-001` siklus vs umur | ✅ jalan | butuh `--age-years` |
| `BAT-002` tanggal produksi kosong | ✅ jalan | `Notice`, sengaja lemah |
| `BAT-003` kapasitas turun | ✅ jalan | |
| `BAT-004` FCC > design | ✅ jalan | |
| `BAT-005` lompatan riwayat | ✅ jalan | 2 pemicu; pemicu 2 tidak menyala di mesin referensi (6,43% < 8%) |
| `BAT-006` runtime terukur | ✅ jalan | dari `<EnergyDrains>`, bukan `<RuntimeEstimates>` |
| `IDN-001` BIOS vs instal OS | ✅ jalan | keluar 63 bulan di mesin referensi |
| `IDN-002` serial placeholder | ✅ jalan | serial kosong **tidak** dianggap placeholder |
| `IDN-004` model/SKU/board | ✅ jalan | SKU↔board sepakat = normal |
| `IDN-005` populasi RAM | ✅ jalan | `High` karena 2 kelas WMI |
| `IDN-006` kecepatan RAM | ✅ jalan | `Info` saja |
| `IDN-007` lisensi | ✅ jalan | key tidak pernah dibaca |
| `FIR-002` Secure Boot | ✅ jalan | dari registry, **tanpa admin** (koreksi dokumentasi) |
| `FIR-005` UUID tidak wajar | ✅ jalan | |
| `KEY-001` phantom repeat | ✅ jalan | tanpa admin; rekam via Raw Input (PowerShell `Add-Type`) |
| `KEY-004` tombol mati | ✅ jalan | **hanya** sesi terpandu (`--guided`); diam di sesi bebas |
| `correlate` | ✅ jalan | dipanggil dari CLI, ikut sidik isi |
| `--show-identity` / redaksi | ✅ jalan | redaksi default aktif |
| `run --fail-on` | ✅ jalan | exit 1 bila ada temuan ≥ ambang |
| `input --record/--trace` | ✅ jalan | rekaman teks TSV, bisa dianalisis ulang |
| `input --save` | ✅ jalan | hasil rekaman bisa dikirim/di-commit sebagai bukti |
| `STO-004` kapasitas drive | ✅ jalan | tanpa admin; tabel pabrik dikurasi + URL sumber tercetak |
| `STB-001..005` keandalan sistem | ✅ jalan | Event Log `System`, tanpa admin; crash, WHEA, error disk, log dihapus, cakupan log |
| `DSP-001` panel lebih baru dari BIOS | ✅ jalan | EDID `WmiMonitorID` + tanggal BIOS, tanpa admin |
| `DSP-002` driver grafis belum terpasang | ✅ jalan | `Win32_VideoController.Name` |
| `CPU-001` CPU tidak sesuai spek seri | ✅ jalan | `Win32_Processor.Name` vs tabel kurasi `CPU_TABLE` |

Belum:

| Finding | Penghalang |
|---|---|
| `STO-001..003` | SMART butuh admin (IOCTL); `smartctl` tidak ada |
| `STO-005` | butuh tabel kelas drive + sumber datasheet per model |
| `FIR-001` | baca NVRAM lewat `GetFirmwareEnvironmentVariableW` ditolak tanpa elevasi (err 1314) |
| `FIR-003..004` | butuh tabel tanggal rilis BIOS per model |
| `IDN-003` | butuh input manusia (foto stiker) — jangan menebak |
| `KEY-002..003` | butuh logika distribusi (KEY-002) dan sesi kombinasi (KEY-003) |

Urutan kalau dilanjutkan: `FIR-003/004` (kerja data) → `STO-001..003` (butuh admin)
→ `STO-005` (butuh tabel kelas drive). `KEY-002/003` sengaja ditaruh belakang: keduanya
paling rawan salah tuduh dan nilainya lebih kecil dibanding dua temuan pertama.

Yang **tidak** dikerjakan: dead pixel/backlight bleed, kualitas panel (TN dari
IPS), thermal, stress test. Bukan karena tidak mungkin, tapi karena hasilnya
tidak bisa dipertanggungjawabkan dalam 5 menit di meja penjual — dan itu
melanggar aturan `how_to_verify`. Yang **bisa** dikerjakan dari display —
tanggal produksi panel (EDID) — sudah masuk `DSP-001`.

---

## 10. KEANDALAN SISTEM (EVENT LOG) — `STB-*`

Sumber: log `System` Windows via `Get-WinEvent` — **tanpa admin**.
Terbaca di mesin referensi: 5.133 kejadian sejak 2026-08-30 (sama dengan tanggal instal OS).

Kenapa modul ini ada: riwayat crash, error hardware, error disk, dan **jejak
log yang dihapus** tidak muncul di WMI mana pun. Penjual yang mau menyembunyikan
riwayat crash bisa menghapus log — tetapi penghapusan itu sendiri tercatat
(`EventLog` 104).

### STB-001 — Unit pernah mati mendadak
- **Klaim:** "Windows mencatat N kali unit mati tanpa shutdown bersih (terakhir …)."
- **Bukti:** `Microsoft-Windows-Kernel-Power` id 41 dan `EventLog` id 6008.
  Keduanya sering tercatat berpasangan untuk satu insiden, jadi jumlahnya
  diambil `max(41, 6008)` — **bukan** dijumlahkan.
- **Severity:** `Notice` bila ≥1, `Warn` bila ≥5. Keyakinan `Medium`.
- **Verifikasi manual:** Event Viewer → Windows Logs → System → Filter Current
  Log → Event ID `41,6008`.
- **Risiko positif palsu:** baterai habis sampai mati total, charger/kabel
  longgar, reset paksa (tombol power ditahan), BSOD karena driver.

### STB-002 — Error hardware tercatat
- **Klaim:** "Log sistem mencatat N kejadian error hardware (WHEA-Logger 17/18/19)."
- **Bukti:** provider `Microsoft-Windows-WHEA-Logger` id 17/18/19.
- **Severity:** `Warn`, keyakinan `Medium`.
- **Verifikasi manual:** Event Viewer → System → Filter → Source
  `Microsoft-Windows-WHEA-Logger`.
- **Risiko positif palsu:** WHEA juga mencatat error **dikoreksi** dari driver/
  firmware yang belum stabil; overclock/undervolt juga memunculkannya.

### STB-003 — Error baca/tulis disk tercatat
- **Klaim:** "Log sistem mencatat N kejadian error disk (provider `disk` 7/51/153)."
- **Severity:** `Warn`, keyakinan `Medium`.
- **Verifikasi manual:** Event Viewer → System → Filter → Source `disk`.
- **Risiko positif palsu:** kabel SATA longgar, perubahan mode AHCI.

### STB-004 — Log sistem pernah dihapus
- **Klaim:** "Log sistem dihapus pada [tanggal] (EventLog 104)."
- **Bukti:** `EventLog` id 104, dibandingkan dengan tanggal instal OS.
- **Severity:** `Notice` (`Low`) bila tanggal hapus ≤ tanggal instal OS
  (wajar: instal ulang); `Warn` (`Medium`) bila **setelah** instal OS.
- **Verifikasi manual:** Event Viewer → System → Filter → Event ID `104`.
- **Risiko positif palsu:** Windows Reset, instal ulang, alat pembersih log.

### STB-005 — Log tidak mencakup sejak Windows terpasang
- **Klaim:** "Kejadian tertua di log [tanggal] — N bulan setelah Windows terpasang."
- **Severity:** `Notice`, keyakinan `Low`. Ambang: >1 bulan.
- **Verifikasi manual:** `Get-WinEvent -LogName System -Oldest -MaxEvents 1`
  vs `systeminfo` → Original Install Date.
- **Risiko positif palsu:** log `System` punya ukuran maksimum dan berputar saat
  penuh — unit lama bisa kehilangan kejadian paling tua.

---

## 11. LAYAR / PANEL — `DSP-*`

Sumber: EDID panel via `WmiMonitorID` (pabrikan, kode produk, tahun + minggu
produksi) dan `Win32_VideoController.Name` — **tanpa admin**.
Terbaca di mesin referensi: `BOE 09EF`, tahun 2020 minggu 53, adapter
`Intel(R) UHD Graphics`.

### DSP-001 — Panel dibuat setelah BIOS unit ini dirilis
- **Klaim:** "Panel (EDID …) diproduksi [bulan] — N bulan setelah BIOS dirilis."
- **Bukti:** EDID `YearOfManufacture`/`WeekOfManufacture` vs `Win32_BIOS.ReleaseDate`.
  Minggu → bulan didekati `((week-1)/4)+1`, dijepit 1..=12.
- **Severity:** `Notice`, keyakinan `Medium` (dua sumber: EDID + SMBIOS).
- **Verifikasi manual:** `Get-CimInstance -Namespace root/wmi -ClassName
  WmiMonitorID` → `YearOfManufacture`, `WeekOfManufacture`; bandingkan dengan
  `wmic bios get releasedate`. Atau baca label di kabel fleksibel panel.
- **Risiko positif palsu:** BIOS yang di-update belakangan punya tanggal lebih
  baru; panel yang tahun produksinya tidak diisi/tidak akurat; layar pecah lalu
  diganti adalah perbaikan yang sah, bukan penipuan.
- **Catatan:** panel yang lebih tua dari BIOS adalah normal (dibuat sebelum
  perakitan) — tidak pernah dilaporkan.

### DSP-002 — Driver grafis belum terpasang
- **Klaim:** "Adapter grafis yang aktif adalah 'Microsoft Basic Display Adapter'."
- **Bukti:** `Win32_VideoController.Name`.
- **Severity:** `Notice`, keyakinan `Low`.
- **Verifikasi manual:** Device Manager → Display adapters.
- **Risiko positif palsu:** instal ulang OS baru selesai; driver bentrok setelah
  update.

### Yang tetap **tidak** dikerjakan di display
Dead pixel, backlight bleed, dan **kualitas panel** (TN dari IPS) tetap tidak
bisa diperiksa dari data ini — butuh tes visual atau datasheet panel.

---

## 12. PROSESOR — `CPU-*`

Sumber: `Win32_Processor.Name` — **tanpa admin**.
Terbaca di mesin referensi: `11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz` (2 core, 4 thread).

### CPU-001 — Nama CPU tidak ada di konfigurasi pabrik seri ini
- **Klaim:** "Prosesor yang terbaca \"…\" — tidak ada di daftar konfigurasi pabrik untuk seri ini (i3-1115G4 / i5-11300H)."
- **Bukti:** `Win32_Processor.Name` vs tabel kurasi `CPU_TABLE` di `rules/cpu.rs`
  (sumber: halaman spesifikasi resmi, URL + tanggal kurasi ikut tercetak di blok bukti).
- **Severity:** `Notice`, keyakinan `Low`.
- **Kenapa Low dan bukan tuduhan:** di laptop modern CPU disolder ke mainboard,
  jadi nama yang tidak cocok lebih menunjuk ke **board yang diganti** atau seri
  yang diklaim keliru daripada CPU yang ditukar. Varian regional kadang tidak
  terdokumentasi di halaman resmi, dan tabel hanya berisi seri yang sudah dikurasi.
- **Verifikasi manual:** `wmic cpu get name`, lalu buka halaman spesifikasi resmi
  seri tersebut dan bandingkan bagian Processor; atau cek label board di penutup bawah.
- **Catatan:** seri yang tidak ada di tabel menghasilkan **nol** temuan — menuduh
  tanpa pembanding adalah menebak. Kecepatan, suhu, dan throttling tidak diperiksa
  di sini (butuh stress test).
