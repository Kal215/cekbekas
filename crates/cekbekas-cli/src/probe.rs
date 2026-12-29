//! Probe langsung ke mesin. Hanya jalan di Windows; di sistem lain tetap bisa
//! dikompilasi dan mengembalikan status "tidak tersedia", sehingga CI Linux
//! tidak perlu `cfg` khusus.
//!
//! # Kenapa satu proses PowerShell, bukan belasan
//!
//! Versi pertama memanggil `powershell -Command` untuk **setiap field** — tujuh
//! proses untuk satu laporan, masing-masing ~300 ms startup. Selain lambat,
//! setiap proses terpisah adalah kesempatan berbeda untuk gagal, sehingga
//! laporan bisa berisi campuran data dari beberapa titik waktu. Sekarang semua
//! field dibaca dalam satu skrip yang mencetak `kunci=nilai` per baris, lalu
//! di-parse di Rust. Hasilnya satu snapshot dan satu titik kegagalan.

use crate::report::{Machine, ModuleSection, Report};
use cekbekas_core::model::{ModuleId, ModuleReport, ModuleStatus};
use cekbekas_core::rules::battery::{self, BatteryContext};
use cekbekas_core::rules::cpu;
use cekbekas_core::rules::display;
use cekbekas_core::rules::firmware::{self, FirmwareInfo, SecureBoot};
use cekbekas_core::rules::identity::{self, Date, IdentityContext, IdentityInfo, MemoryModule};
use cekbekas_core::rules::stability;
use cekbekas_core::rules::storage::{self, StorageContext};
use cekbekas_core::sources::battery_report;
use cekbekas_core::sources::cpu as cpu_source;
use cekbekas_core::sources::disk;
use cekbekas_core::sources::edid;
use cekbekas_core::sources::eventlog;
use std::collections::HashMap;
use std::process::{Command, ExitCode};

pub fn run_all(args: &[String]) -> ExitCode {
    let mut age_years: Option<f64> = None;
    let mut show_identity = false;
    let mut require_complete = false;
    let mut fail_on: Option<cekbekas_core::Severity> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--age-years" => {
                i += 1;
                let Some(years) = args
                    .get(i)
                    .map(String::as_str)
                    .and_then(crate::parse_age_years)
                else {
                    eprintln!("--age-years butuh angka tahun yang valid, misal 5.5");
                    return ExitCode::from(2);
                };
                age_years = Some(years);
            }
            "--show-identity" => show_identity = true,
            // Gerbang kejujuran: menolak laporan yang belum memeriksa semua
            // modul. `--fail-on` hanya melihat temuan yang ada, sehingga unit
            // yang SMART-nya tidak terbaca bisa lolos "bersih" — padahal justru
            // bagian yang paling ingin diketahui pembeli bekas.
            "--require-complete" => require_complete = true,
            // Sama seperti `battery --fail-on`: membuat `run` bisa dipakai
            // sebagai gerbang (exit 1 bila ada temuan >= ambang), sehingga
            // pemeriksaan unit bisa diotomatiskan di skrip.
            "--fail-on" => {
                i += 1;
                let Some(sev) = args.get(i).map(String::as_str).and_then(parse_severity) else {
                    eprintln!("--fail-on butuh salah satu: info, notice, warn, critical");
                    return ExitCode::from(2);
                };
                fail_on = Some(sev);
            }
            // Diterima tapi tidak berpengaruh: redaksi sudah jadi default.
            // Tetap diizinkan supaya skrip lama tidak rusak.
            "--redact" => {}
            other => {
                eprintln!("argumen tidak dikenal: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let probe = MachineProbe::read();
    let machine = probe.to_machine();

    let mut modules = vec![
        battery_probe(age_years),
        identity_probe(&probe, &machine),
        firmware_probe(&probe),
        storage_probe(&probe),
        stability_probe(&probe, &machine),
        display_probe(&probe, &machine),
        cpu_probe(&probe),
    ];
    // Modul yang sumbernya belum bisa dibaca tanpa admin tetap ditampilkan
    // supaya pembaca tahu apa yang **tidak** diperiksa, bukan mengira bersih.
    modules.push(ModuleSection::from_report(&ModuleReport::needs_session(
        ModuleId::Input,
        "uji keyboard tidak butuh admin, tapi butuh ketikan nyata: \
         `cekbekas input --record --seconds 20 --guided` lalu \
         `cekbekas input --trace sesi.txt`",
    )));

    let mut r = Report::new(crate::now_rfc3339_pub(), machine, modules);
    if show_identity {
        r = r.with_identity();
    }
    print!("{}", r.render_text());

    // Exit code dari ambang, bukan dari jumlah temuan: pemanggil yang menentukan
    // seberapa ketat gerbangnya. Severity tertinggi diambil dari temuan yang
    // benar-benar tercetak, sehingga tidak ada keputusan tersembunyi.
    if require_complete && !r.is_complete() {
        eprintln!("laporan belum lengkap: {}", {
            let v: Vec<String> = r
                .unchecked_modules()
                .into_iter()
                .map(|(m, reason)| format!("{m} {reason}"))
                .collect();
            v.join("; ")
        });
        return ExitCode::from(1);
    }
    match (fail_on, crate::report::worst_severity(&r.findings())) {
        (Some(threshold), Some(w)) if w >= threshold => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn parse_severity(s: &str) -> Option<cekbekas_core::Severity> {
    match s {
        "info" => Some(cekbekas_core::Severity::Info),
        "notice" => Some(cekbekas_core::Severity::Notice),
        "warn" => Some(cekbekas_core::Severity::Warn),
        "critical" => Some(cekbekas_core::Severity::Critical),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Satu snapshot dari mesin
// ---------------------------------------------------------------------------

/// Data mentah hasil satu kali probe. Nilai kosong berarti "tidak terbaca",
/// yang berbeda dari "kosong".
#[derive(Debug, Default, Clone)]
struct MachineProbe {
    values: HashMap<String, String>,
    memory: Vec<MemoryModule>,
}

impl MachineProbe {
    fn read() -> Self {
        if !cfg!(windows) {
            return Self::default();
        }
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(probe_script())
            .output();
        let Ok(out) = out else {
            return Self::default();
        };
        Self::parse(&String::from_utf8_lossy(&out.stdout))
    }

    /// Parse keluaran `kunci=nilai` per baris.
    fn parse(text: &str) -> Self {
        let mut values = HashMap::new();
        let mut memory: Vec<MemoryModule> = Vec::new();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() {
                continue;
            }
            // Item RAM berulang (bisa >1 keping) diberi kunci bernomor.
            if let Some(rest) = k.strip_prefix("mem.") {
                let Some((idx, field)) = rest.split_once('.') else {
                    continue;
                };
                let Ok(idx) = idx.parse::<usize>() else {
                    continue;
                };
                if memory.len() <= idx {
                    memory.resize(idx + 1, MemoryModule::default());
                }
                let m = &mut memory[idx];
                match field {
                    "capacity" => m.capacity_bytes = v.parse().unwrap_or(0),
                    "speed" => m.configured_speed_mts = v.parse().ok(),
                    "part" if !v.is_empty() => m.part_number = Some(v.to_string()),
                    "locator" if !v.is_empty() => m.device_locator = Some(v.to_string()),
                    _ => {}
                }
                continue;
            }
            values.insert(k.to_string(), v.to_string());
        }
        memory.retain(|m| m.capacity_bytes > 0);
        Self { values, memory }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    fn string(&self, key: &str) -> String {
        self.get(key).unwrap_or_default().to_string()
    }

    fn u32_of(&self, key: &str) -> Option<u32> {
        self.get(key)?.parse().ok()
    }

    /// Bangun [`IdentityInfo`] dari nilai mentah.
    fn identity_info(&self) -> IdentityInfo {
        IdentityInfo {
            bios_serial: self.get("bios_serial").map(str::to_string),
            board_serial: self.get("board_serial").map(str::to_string),
            chassis_serial: self.get("chassis_serial").map(str::to_string),
            model: self.get("model").map(str::to_string),
            sku: self.get("sku").map(str::to_string),
            board_product: self.get("board_product").map(str::to_string),
            product_name: self.get("product_name").map(str::to_string),
            memory_modules: self.memory.clone(),
            memory_slot_count: self.u32_of("memory_slots"),
            cpu_max_clock_mhz: self.u32_of("cpu_max_clock"),
            license_status: self.u32_of("license_status"),
            oem_key_present: self
                .get("oa3_present")
                .map(|v| v.eq_ignore_ascii_case("true")),
        }
    }

    /// Bangun [`FirmwareInfo`] dari nilai mentah.
    ///
    /// `platform_key_present` **selalu** `None` di jalur tanpa admin: PK hanya
    /// bisa dibaca lewat `Get-SecureBootUEFI -Name PK` yang butuh elevasi.
    /// Registry tidak menyimpannya, jadi mengaku tahu adalah kebohongan.
    fn firmware_info(&self) -> FirmwareInfo {
        FirmwareInfo {
            secure_boot: self.get("secure_boot").map(|v| {
                if v.trim() == "1" {
                    SecureBoot::On
                } else {
                    SecureBoot::Off
                }
            }),
            platform_key_present: None,
            bios_vendor: self.get("manufacturer").map(str::to_string),
            bios_version: self.get("bios_version").map(str::to_string),
            uuid: self.get("uuid").map(str::to_string),
        }
    }

    fn to_machine(&self) -> Machine {
        Machine {
            manufacturer: self.string("manufacturer"),
            model: self.string("model"),
            bios_version: self.string("bios_version"),
            bios_date: self.string("bios_date"),
            os_caption: self.string("os_caption"),
            os_build: self.string("os_build"),
            os_install_date: self.string("os_install_date"),
            serial: self.string("bios_serial"),
            uuid: self.string("uuid"),
        }
    }
}

/// Skrip yang dibaca sekali jalan. Setiap baris `kunci=nilai`.
///
/// Catatan desain: tanggal dipaksa ke `yyyy-MM-dd` di sini, bukan dibiarkan
/// locale-dependent, dan `OA3xOriginalProductKey` hanya dicek **ada/tidak**
/// lewat cast ke bool — nilainya tidak pernah keluar dari PowerShell.
fn probe_script() -> &'static str {
    r#"
$ErrorActionPreference = 'SilentlyContinue'
function P($k, $v) { if ($null -ne $v -and "$v" -ne '') { "$k=$v" } }

$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$board = Get-CimInstance Win32_BaseBoard
$enc = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$prod = Get-CimInstance Win32_ComputerSystemProduct
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$arr = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1
$mem = @(Get-CimInstance Win32_PhysicalMemory)

P 'manufacturer' $cs.Manufacturer
P 'model' $cs.Model
P 'sku' $cs.SystemSKUNumber
P 'product_name' $prod.Name
P 'uuid' $prod.UUID
P 'bios_version' $bios.SMBIOSBIOSVersion
P 'bios_serial' $bios.SerialNumber
if ($bios.ReleaseDate) { P 'bios_date' (([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd')) }
P 'board_product' $board.Product
P 'board_serial' $board.SerialNumber
P 'chassis_serial' $enc.SerialNumber
P 'os_caption' $os.Caption
P 'os_build' $os.Version
if ($os.InstallDate) { P 'os_install_date' (([datetime]$os.InstallDate).ToString('yyyy-MM-dd')) }
P 'cpu_max_clock' $cpu.MaxClockSpeed; P 'cpu.name' $cpu.Name
P 'cpu.cores' $cpu.NumberOfCores; P 'cpu.threads' $cpu.NumberOfLogicalProcessors
P 'memory_slots' $arr.MemoryDevices

for ($i = 0; $i -lt $mem.Count; $i++) {
  $m = $mem[$i]
  P "mem.$i.capacity" $m.Capacity
  P "mem.$i.speed" $m.ConfiguredClockSpeed
  P "mem.$i.part" $m.PartNumber
  P "mem.$i.locator" $m.DeviceLocator
}

$sls = Get-CimInstance SoftwareLicensingService
P 'oa3_present' ([bool]($sls.OA3xOriginalProductKey))
$lic = Get-CimInstance SoftwareLicensingProduct |
  Where-Object { $_.PartialProductKey -and $_.Name -like 'Windows*' } |
  Select-Object -First 1
P 'license_status' $lic.LicenseStatus

# Secure Boot dari registry: terbukti bisa dibaca tanpa admin, sedangkan
# Confirm-SecureBootUEFI menolak ("Unable to set proper privileges").
$sb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
P 'secure_boot' $sb.UEFISecureBootEnabled

# Identitas drive TIDAK butuh admin (berbeda dari SMART). InterfaceType hampir
# selalu 'IDE' bahkan untuk NVMe, jadi bus sebenarnya diambil dari
# MSFT_PhysicalDisk.BusType (11=SATA, 17=NVMe) dan dicocokkan lewat nomor drive.
$phys = @(Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk)
$drives = @(Get-CimInstance Win32_DiskDrive)
for ($i = 0; $i -lt $drives.Count; $i++) {
  $d = $drives[$i]
  $p = $phys | Where-Object { "$($_.DeviceId)" -eq "$($d.Index)" } | Select-Object -First 1
  P "disk.$i.model" $d.Model
  P "disk.$i.size_bytes" $d.Size
  P "disk.$i.firmware" $d.FirmwareRevision
  P "disk.$i.pnp" $d.PNPDeviceID
  if ($p) { P "disk.$i.bus_type" $p.BusType }
  P "disk.$i.interface" $d.InterfaceType
}

# Riwayat keandalan dari Event Log System — terbaca tanpa admin.
# Kejadian dicari per provider+id karena banyak provider memakai id yang sama.
function EvStat($providers, $ids) {
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName=$providers; Id=$ids } -MaxEvents 200)
  if ($ev.Count -eq 0) { return @(0, '') }
  return @($ev.Count, $ev[0].TimeCreated.ToString('yyyy-MM-dd'))
}
$oldest = Get-WinEvent -LogName System -Oldest -MaxEvents 1
if ($oldest) { P 'stb.oldest' $oldest.TimeCreated.ToString('yyyy-MM-dd') }
$syslog = Get-WinEvent -ListLog System
if ($syslog) { P 'stb.record_count' $syslog.RecordCount }
$kp = EvStat @('Microsoft-Windows-Kernel-Power') @(41)
P 'stb.kp41' $kp[0]; if ($kp[1]) { P 'stb.kp41_latest' $kp[1] }
$e6008 = EvStat @('EventLog') @(6008)
P 'stb.ev6008' $e6008[0]; if ($e6008[1]) { P 'stb.ev6008_latest' $e6008[1] }
$whea = EvStat @('Microsoft-Windows-WHEA-Logger') @(17,18,19)
P 'stb.whea' $whea[0]; if ($whea[1]) { P 'stb.whea_latest' $whea[1] }
$dsk = EvStat @('disk') @(7,51,153)
P 'stb.diskerr' $dsk[0]; if ($dsk[1]) { P 'stb.diskerr_latest' $dsk[1] }
$clr = EvStat @('EventLog') @(104)
P 'stb.log_cleared' $clr[0]; if ($clr[1]) { P 'stb.log_cleared_latest' $clr[1] }

# EDID panel layar (WmiMonitorID) — juga tanpa admin.
$mons = @(Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID | Where-Object { $_.Active })
$mi = 0
foreach ($m in $mons) {
  $mfr = -join ($m.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
  $prod = -join ($m.ProductCodeID | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
  $ser = -join ($m.SerialNumberID | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })
  P "dsp.$mi.mfr" $mfr
  P "dsp.$mi.product" $prod
  P "dsp.$mi.serial" $ser
  P "dsp.$mi.year" $m.YearOfManufacture
  P "dsp.$mi.week" $m.WeekOfManufacture
  $mi++
}
$vc = Get-CimInstance Win32_VideoController | Select-Object -First 1
P 'gpu.name' $vc.Name
"#
}

// ---------------------------------------------------------------------------
// Modul
// ---------------------------------------------------------------------------

fn battery_probe(age_years: Option<f64>) -> ModuleSection {
    match battery_report_from_powercfg() {
        Ok(xml) => match battery_report::parse(&xml) {
            Ok(parsed) => {
                let Some(info) = parsed.primary() else {
                    return ModuleSection::from_report(&ModuleReport::unavailable(
                        ModuleId::Battery,
                        "laporan powercfg tidak memuat baterai (desktop?)",
                    ));
                };
                let mut findings = battery::evaluate(
                    info,
                    BatteryContext {
                        device_age_years: age_years,
                    },
                );
                // Aturan riwayat hanya jalan bila blok <History> memang ada;
                // laporan lama/terpotong tidak boleh dianggap "bersih".
                findings.extend(battery::evaluate_history(&parsed));
                ModuleSection::from_report(&ModuleReport::new(
                    ModuleId::Battery,
                    ModuleStatus::Ok,
                    findings,
                ))
            }
            Err(e) => ModuleSection::from_report(&ModuleReport::new(
                ModuleId::Battery,
                ModuleStatus::Partial {
                    missing: vec![format!("parse: {e}")],
                },
                Vec::new(),
            )),
        },
        Err(reason) => ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Battery,
            ModuleStatus::Unavailable { reason },
            Vec::new(),
        )),
    }
}

fn battery_report_from_powercfg() -> Result<String, String> {
    if !cfg!(windows) {
        return Err("powercfg hanya ada di Windows".to_string());
    }
    let dir = std::env::temp_dir();
    let path = dir.join(format!("cekbekas-batt-{}.xml", std::process::id()));
    let out = Command::new("powercfg")
        .args(["/batteryreport", "/xml", "/output"])
        .arg(&path)
        .output()
        .map_err(|e| format!("gagal menjalankan powercfg: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "powercfg gagal: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let xml = std::fs::read_to_string(&path).map_err(|e| format!("laporan tidak terbaca: {e}"))?;
    let _ = std::fs::remove_file(&path);
    Ok(xml)
}

fn identity_probe(probe: &MachineProbe, machine: &Machine) -> ModuleSection {
    let ctx = IdentityContext {
        bios_date: Date::parse(&machine.bios_date),
        os_install_date: Date::parse(&machine.os_install_date),
    };

    let mut missing = Vec::new();
    if ctx.bios_date.is_none() {
        missing.push("tanggal BIOS tidak terbaca".to_string());
    }
    if ctx.os_install_date.is_none() {
        missing.push("tanggal instal OS tidak terbaca".to_string());
    }

    let mut findings = identity::evaluate(ctx);
    findings.extend(identity::evaluate_device(&probe.identity_info()));

    let status = if ctx.bios_date.is_some() && ctx.os_install_date.is_some() {
        ModuleStatus::Ok
    } else {
        ModuleStatus::Partial { missing }
    };
    ModuleSection::from_report(&ModuleReport::new(ModuleId::Identity, status, findings))
}

fn firmware_probe(probe: &MachineProbe) -> ModuleSection {
    let info = probe.firmware_info();
    let findings = firmware::evaluate(&info);
    let status = if info.secure_boot.is_some() {
        ModuleStatus::Ok
    } else {
        ModuleStatus::Partial {
            missing: vec!["status Secure Boot tidak terbaca dari registry".to_string()],
        }
    };
    ModuleSection::from_report(&ModuleReport::new(ModuleId::Firmware, status, findings))
}

/// Modul CPU: cocokkan nama prosesor dengan konfigurasi pabrik seri.
fn cpu_probe(probe: &MachineProbe) -> ModuleSection {
    let info = cpu_source::from_probe(&probe.values);
    if !info.has_name() {
        return ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Cpu,
            ModuleStatus::Unavailable {
                reason: "nama prosesor tidak terbaca dari WMI".to_string(),
            },
            Vec::new(),
        ));
    }

    let series = probe.string("product_name") + " " + &probe.string("model");
    let findings = cpu::evaluate(&info, series.trim());

    let scope = match (info.cores, info.threads) {
        (Some(c), Some(t)) => format!("{} ({c} core, {t} thread)", info.name.trim()),
        _ => info.name.trim().to_string(),
    };

    ModuleSection::from_report(&ModuleReport::new(
        ModuleId::Cpu,
        ModuleStatus::Ok,
        findings,
    ))
    .with_scope("prosesor", scope)
}

/// Modul keandalan: riwayat crash/error dari Event Log `System`.
///
/// Terbaca tanpa admin. Kalau log-nya sendiri tidak terbaca (`oldest_event`
/// kosong), status dilaporkan `Unavailable` — bukan "bersih". Perbedaan itu
/// penting: "tidak ada crash" dan "tidak bisa melihat log" adalah dua hal
/// berbeda, dan hanya salah satunya yang membuat pembeli tenang.
fn stability_probe(probe: &MachineProbe, machine: &Machine) -> ModuleSection {
    let info = eventlog::from_probe(&probe.values);
    if info.oldest_event.is_none() {
        return ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Stability,
            ModuleStatus::Unavailable {
                reason: "log System tidak terbaca (event log kosong atau tidak diizinkan)"
                    .to_string(),
            },
            Vec::new(),
        ));
    }

    let findings = stability::evaluate(
        &info,
        if machine.os_install_date.is_empty() {
            None
        } else {
            Some(machine.os_install_date.as_str())
        },
    );

    let scope = format!(
        "{} kejadian sejak {}; mati mendadak {}, error hardware {}, error disk {}, log dihapus {}",
        info.record_count.unwrap_or(0),
        info.oldest_event.as_deref().unwrap_or("?"),
        info.unexpected_shutdowns(),
        info.hardware_errors,
        info.disk_errors,
        info.log_cleared,
    );

    ModuleSection::from_report(&ModuleReport::new(
        ModuleId::Stability,
        ModuleStatus::Ok,
        findings,
    ))
    .with_scope("log_system", scope)
}

/// Modul layar: identitas panel dari EDID dan adapter grafis.
fn display_probe(probe: &MachineProbe, machine: &Machine) -> ModuleSection {
    let info = edid::from_probe(&probe.values);
    if info.monitors.is_empty() {
        return ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Display,
            ModuleStatus::Unavailable {
                reason: "EDID panel tidak terbaca dari WMI (WmiMonitorID kosong)".to_string(),
            },
            Vec::new(),
        ));
    }

    let findings = display::evaluate(
        &info,
        if machine.bios_date.is_empty() {
            None
        } else {
            Some(machine.bios_date.as_str())
        },
    );

    let labels = info
        .monitors
        .iter()
        .map(edid::Monitor::label)
        .collect::<Vec<_>>()
        .join("; ");
    let mut section = ModuleSection::from_report(&ModuleReport::new(
        ModuleId::Display,
        ModuleStatus::Ok,
        findings,
    ))
    .with_scope("panel", labels);
    if let Some(g) = &info.gpu {
        section = section.with_scope("adapter_grafis", g.clone());
    }
    section
}

/// Modul storage: yang bisa diperiksa tanpa admin, dan yang tidak.
///
/// Status sengaja `Partial`, bukan `Ok`. Identitas drive terbaca penuh, tapi
/// SMART — satu-satunya sumber yang bisa mengatakan sesuatu tentang *kondisi*
/// drive — butuh elevasi. Melaporkan `Ok` akan membuat pembaca menyimpulkan
/// drive sudah diperiksa kesehatannya, padahal yang diperiksa hanya namanya.
fn storage_probe(probe: &MachineProbe) -> ModuleSection {
    let disks = disk::disks_from_probe(&probe.values);
    let series = probe.string("product_name") + " " + &probe.string("model");

    let findings = storage::evaluate(&StorageContext {
        series: series.trim().to_string(),
        disks: disks.clone(),
    });

    if disks.is_empty() {
        return ModuleSection::from_report(&ModuleReport::new(
            ModuleId::Storage,
            ModuleStatus::Unavailable {
                reason: "identitas drive tidak terbaca dari WMI".to_string(),
            },
            Vec::new(),
        ));
    }

    let scope = disks
        .iter()
        .map(|d| {
            format!(
                "{} {} GB {}",
                d.model,
                d.size_gb(),
                d.bus.map_or("bus tidak terbaca", disk::Bus::label)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");

    ModuleSection::from_report(&ModuleReport::new(
        ModuleId::Storage,
        ModuleStatus::Partial {
            missing: vec![
                "kondisi drive (SMART: jam pakai, write total, sektor rusak) butuh hak \
                 admin; yang diperiksa di sini hanya identitasnya"
                    .to_string(),
            ],
        },
        findings,
    ))
    .with_scope("drive", scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
manufacturer=TIMI
model=RedmiBook 15
sku=TM2039-37663
uuid=2E759177-DDA7-4B76-B5CA-494DD743BD33
bios_version=RMATG5B1P0305
bios_serial=37663/31Z400397
bios_date=2021-05-21
board_product=TM2039
os_caption=Windows 11 Home
os_build=10.0.26300
os_install_date=2026-08-30
cpu_max_clock=2995
memory_slots=2
mem.0.capacity=8589934592
mem.0.speed=3200
mem.0.part=M471A1G44AB0-CWE
mem.0.locator=Controller0-ChannelA
oa3_present=True
license_status=1
secure_boot=0
";

    #[test]
    fn parses_probe_output_into_values() {
        let p = MachineProbe::parse(SAMPLE);
        assert_eq!(p.string("model"), "RedmiBook 15");
        assert_eq!(p.string("bios_date"), "2021-05-21");
        assert_eq!(p.u32_of("memory_slots"), Some(2));
        assert_eq!(p.memory.len(), 1);
        assert_eq!(p.memory[0].capacity_bytes, 8_589_934_592);
        assert_eq!(p.memory[0].configured_speed_mts, Some(3200));
        assert_eq!(
            p.memory[0].device_locator.as_deref(),
            Some("Controller0-ChannelA")
        );
    }

    #[test]
    fn secure_boot_zero_means_off() {
        let p = MachineProbe::parse(SAMPLE);
        assert_eq!(p.firmware_info().secure_boot, Some(SecureBoot::Off));
    }

    #[test]
    fn missing_secure_boot_key_is_unknown_not_off() {
        let p = MachineProbe::parse("model=X\n");
        assert_eq!(p.firmware_info().secure_boot, None);
    }

    #[test]
    fn platform_key_is_never_claimed_from_registry() {
        // PK tidak ada di registry. Klaim apa pun tentangnya harus None.
        let p = MachineProbe::parse(SAMPLE);
        assert_eq!(p.firmware_info().platform_key_present, None);
    }

    #[test]
    fn two_memory_modules_are_parsed_separately() {
        let text = "\
mem.0.capacity=8589934592
mem.0.speed=3200
mem.0.locator=ChannelA
mem.1.capacity=8589934592
mem.1.speed=3200
mem.1.locator=ChannelB
";
        let p = MachineProbe::parse(text);
        assert_eq!(p.memory.len(), 2);
        assert_eq!(p.memory[1].device_locator.as_deref(), Some("ChannelB"));
    }

    #[test]
    fn empty_output_yields_nothing_rather_than_garbage() {
        let p = MachineProbe::parse("");
        assert!(p.values.is_empty());
        assert_eq!(p.memory.len(), 0);
        assert_eq!(p.string("model"), "");
        assert_eq!(p.firmware_info().secure_boot, None);
    }

    #[test]
    fn identity_info_maps_every_field() {
        let info = MachineProbe::parse(SAMPLE).identity_info();
        assert_eq!(info.model.as_deref(), Some("RedmiBook 15"));
        assert_eq!(info.sku.as_deref(), Some("TM2039-37663"));
        assert_eq!(info.memory_slot_count, Some(2));
        assert_eq!(info.license_status, Some(1));
        assert_eq!(info.oem_key_present, Some(true));
        assert_eq!(info.memory_modules.len(), 1);
    }
    /// Modul `input` tidak boleh dilaporkan `needs-admin`.
    ///
    /// Bug nyata yang pernah ada: `run` mencetak `[input] needs-admin` dengan
    /// saran "uji keyboard butuh sesi terpandu". Pembaca yang menuruti label itu
    /// akan menjalankan perintah sebagai administrator dan tetap tidak mendapat
    /// apa pun, karena yang dibutuhkan adalah manusia yang mengetik. Status yang
    /// salah lebih buruk daripada tidak ada status.
    #[test]
    fn input_module_is_not_reported_as_needing_admin() {
        let report = ModuleReport::needs_session(ModuleId::Input, "butuh ketikan nyata");
        let section = ModuleSection::from_report(&report);
        assert_eq!(section.status, "needs-session");
        assert_ne!(
            section.status, "needs-admin",
            "uji keyboard tidak butuh privilege administrator"
        );
        let detail = section.status_detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("ketikan"),
            "detail harus menjelaskan apa yang dibutuhkan: {detail}"
        );
    }
}
