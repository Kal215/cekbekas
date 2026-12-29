//! CLI `cekbekas`.
//!
//! v0.1 punya perintah yang sudah berfungsi penuh tanpa API Windows:
//!
//! - `cekbekas battery --report <file.xml>` — analisis laporan `powercfg`,
//!   bisa dijalankan dengan fixture di mesin apa pun.
//! - `cekbekas verify <report>` — hitung ulang digest laporan.
//!
//! Perintah `run` (probe langsung ke hardware) menyusul; sengaja dipisah supaya
//! core-nya bisa dites di CI Linux tanpa Windows.

mod probe;
mod recorder;
mod report;
mod sha256;

use cekbekas_core::model::{ModuleId, ModuleReport, ModuleStatus};
use cekbekas_core::rules::battery::{self, BatteryContext};
use cekbekas_core::rules::input as input_rules;
use cekbekas_core::sources::battery_report;
use cekbekas_core::sources::input_trace;
use report::{Machine, ModuleSection, Report};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };

    match cmd {
        "battery" => cmd_battery(&args[1..]),
        "input" => cmd_input(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "run" => probe::run_all(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("cekbekas {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("perintah tidak dikenal: {other}");
            usage();
            ExitCode::from(2)
        }
    }
}

fn usage() {
    println!(
        "cekbekas {} — periksa laptop bekas, dengan bukti yang bisa diverifikasi

PEMAKAIAN
    cekbekas battery --report <file.xml>    analisis laporan powercfg /batteryreport
    cekbekas battery --report <file.xml> --age-years 5.5
    cekbekas run [--age-years 5.5] [--fail-on warn] [--require-complete] [--show-identity]
                                            jalankan semua probe di mesin ini (Windows)
    cekbekas input --record --seconds 20 --guided
                                            rekam sesi keyboard (Windows), laporkan phantom repeat
    cekbekas input --trace <file.txt> [--save out.txt]
                                            analisis rekaman keyboard yang sudah tersimpan
    cekbekas verify <report>                hitung ulang digest laporan
    cekbekas --help                         bantuan ini

CONTOH
    powercfg /batteryreport /output batt.xml /xml
    cekbekas battery --report batt.xml --age-years 5.5
    cekbekas input --record --seconds 20 --guided --save sesi.txt
    cekbekas input --trace sesi.txt

CATATAN
    Perintah `battery` tidak butuh Windows API dan bisa dipakai di sistem apa pun,
    sehingga laporan orang lain bisa dianalisis ulang di mesin Anda.",
        env!("CARGO_PKG_VERSION")
    );
}

/// Batas atas `--seconds`: 10 menit. Cukup untuk sesi keyboard terpanjang yang
/// masuk akal, tapi menolak salah ketik yang membuat perintah menggantung.
const MAX_RECORD_SECONDS: u64 = 600;

/// Nilai `--age-years`: angka tahun yang masuk akal, atau `None`.
///
/// Nilai yang tidak bisa dibaca **ditolak**, bukan diabaikan. Sebelumnya
/// `--age-years abc` diam-diam dianggap "tidak diberi umur", sehingga `BAT-001`
/// (siklus vs umur) tidak berjalan padahal pemakai merasa sudah
/// memberitahukannya — hasil yang salah tanpa ada tanda bahwa ada yang salah.
pub(crate) fn parse_age_years(s: &str) -> Option<f64> {
    let v: f64 = s.parse().ok()?;
    // `NaN`/`inf` lolos dari `parse::<f64>()`, dan umur negatif membuat
    // perkiraan siklus jadi negatif. Keduanya bukan umur perangkat.
    if v.is_finite() && v >= 0.0 {
        Some(v)
    } else {
        None
    }
}

fn cmd_battery(args: &[String]) -> ExitCode {
    let mut path: Option<&str> = None;
    let mut age_years: Option<f64> = None;
    let mut fail_on: Option<cekbekas_core::Severity> = None;
    let mut machine = Machine::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--report" | "-r" => {
                i += 1;
                path = args.get(i).map(String::as_str);
            }
            "--age-years" => {
                i += 1;
                let Some(years) = args.get(i).map(String::as_str).and_then(parse_age_years) else {
                    eprintln!("--age-years butuh angka tahun yang valid, misal 5.5");
                    return ExitCode::from(2);
                };
                age_years = Some(years);
            }
            "--fail-on" => {
                i += 1;
                let Some(sev) = args.get(i).map(String::as_str).and_then(parse_severity) else {
                    eprintln!("--fail-on butuh salah satu: info, notice, warn, critical");
                    return ExitCode::from(2);
                };
                fail_on = Some(sev);
            }
            "--bios-date" => {
                i += 1;
                machine.bios_date = args.get(i).cloned().unwrap_or_default();
            }
            "--bios-version" => {
                i += 1;
                machine.bios_version = args.get(i).cloned().unwrap_or_default();
            }
            "--model" => {
                i += 1;
                machine.model = args.get(i).cloned().unwrap_or_default();
            }
            "--os-install-date" => {
                i += 1;
                machine.os_install_date = args.get(i).cloned().unwrap_or_default();
            }
            other => {
                eprintln!("argumen tidak dikenal: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        eprintln!("butuh --report <file.xml>");
        return ExitCode::from(2);
    };

    let xml = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tidak bisa membaca {path}: {e}");
            return ExitCode::from(2);
        }
    };

    let parsed = match battery_report::parse(&xml) {
        Ok(p) => p,
        // File yang bukan laporan baterai = salah pengguna, bukan hasil
        // pemeriksaan. Kalau ini dilaporkan sebagai `[battery] unavailable`
        // dengan exit 0, pemakai bisa menyimpulkan "baterainya tidak bisa
        // diperiksa" padahal yang salah adalah file yang mereka berikan.
        Err(battery_report::ParseError::NotABatteryReport) => {
            eprintln!("{path}: isinya bukan laporan `powercfg /batteryreport /xml`");
            eprintln!("buat dulu: powercfg /batteryreport /xml /output batt.xml");
            return ExitCode::from(2);
        }
        Err(e) => {
            let rep = ModuleReport::new(
                ModuleId::Battery,
                ModuleStatus::Unavailable {
                    reason: e.to_string(),
                },
                Vec::new(),
            );
            return print_report(machine, &rep, None, fail_on);
        }
    };

    let Some(info) = parsed.primary() else {
        eprintln!("laporan tidak berisi baterai");
        return ExitCode::from(1);
    };

    let findings = battery::evaluate(
        info,
        BatteryContext {
            device_age_years: age_years,
        },
    );
    let worst = report::worst_severity(&findings.iter().collect::<Vec<_>>());
    let rep = ModuleReport::new(ModuleId::Battery, ModuleStatus::Ok, findings);
    print_report(machine, &rep, worst, fail_on)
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

/// Cetak laporan, lalu tentukan exit code dari tingkat keparahan tertinggi.
///
/// `--fail-on warn` membuat perintah ini bisa dipakai di script: exit 1 bila ada
/// temuan `warn` atau lebih tinggi, sehingga pemeriksaan bisa diotomatiskan
/// (misal di gerbang penerimaan unit bekas).
fn print_report(
    machine: Machine,
    module: &ModuleReport,
    worst: Option<cekbekas_core::Severity>,
    fail_on: Option<cekbekas_core::Severity>,
) -> ExitCode {
    let r = Report::new(
        now_rfc3339(),
        machine,
        vec![ModuleSection::from_report(module)],
    );
    print!("{}", r.render_text());

    match (fail_on, worst) {
        (Some(threshold), Some(w)) if w >= threshold => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

/// Argumen `cekbekas input`.
struct InputArgs<'a> {
    seconds: u64,
    guided: bool,
    trace_path: Option<&'a str>,
    save: Option<&'a str>,
    fail_on: Option<cekbekas_core::Severity>,
    record: bool,
}

fn parse_input_args(args: &[String]) -> Result<InputArgs<'_>, ExitCode> {
    let mut a = InputArgs {
        seconds: 20,
        guided: false,
        trace_path: None,
        save: None,
        fail_on: None,
        record: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--record" => a.record = true,
            "--seconds" => {
                i += 1;
                let Some(n) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("--seconds butuh angka detik");
                    return Err(ExitCode::from(2));
                };
                // Rekaman 0 detik tidak bisa berisi apa pun, dan tanpa penjagaan
                // ini hasilnya "keyboard mungkin tidak terdeteksi" — menuduh
                // perangkat untuk kesalahan argumen. Batas atas ada supaya
                // perintah tidak bisa menggantung tanpa batas karena salah ketik
                // (`--seconds 20000`).
                if n == 0 || n > MAX_RECORD_SECONDS {
                    eprintln!("--seconds harus antara 1 dan {MAX_RECORD_SECONDS}");
                    return Err(ExitCode::from(2));
                }
                a.seconds = n;
            }
            // Sesi terpandu: pengguna diinstruksikan menekan SEMUA tombol. Hanya
            // di mode inilah KEY-004 (tombol mati) boleh menyala.
            "--guided" => {
                a.guided = true;
                a.record = true;
            }
            "--trace" | "-t" => {
                i += 1;
                a.trace_path = args.get(i).map(String::as_str);
            }
            "--save" => {
                i += 1;
                a.save = args.get(i).map(String::as_str);
            }
            "--fail-on" => {
                i += 1;
                let Some(sev) = args.get(i).map(String::as_str).and_then(parse_severity) else {
                    eprintln!("--fail-on butuh salah satu: info, notice, warn, critical");
                    return Err(ExitCode::from(2));
                };
                a.fail_on = Some(sev);
            }
            other => {
                eprintln!("argumen tidak dikenal: {other}");
                return Err(ExitCode::from(2));
            }
        }
        i += 1;
    }
    Ok(a)
}

/// Ambil trace dari rekaman tersimpan, atau rekam baru.
///
/// Dua mode ini punya konsekuensi berbeda yang harus disadari pengguna:
/// analisis rekaman bersifat *offline dan bisa diulang*, sedangkan perekaman
/// langsung menghasilkan bukti baru yang tidak bisa diulang setelah sesinya
/// lewat.
fn acquire_trace(a: &InputArgs<'_>) -> Result<cekbekas_core::rules::input::InputTrace, ExitCode> {
    if let Some(path) = a.trace_path {
        let Ok(text) = std::fs::read_to_string(path) else {
            eprintln!("tidak bisa membaca {path}");
            return Err(ExitCode::from(2));
        };
        let t = input_trace::parse(&text);
        // File yang sama sekali tidak berbentuk rekaman harus ditolak, bukan
        // dilaporkan sebagai "0 kejadian" — bagi pemakai, "0 kejadian" berarti
        // "keyboard tidak terdeteksi", padahal yang salah adalah file yang
        // mereka tunjuk. Header dikenali dari penanda versi yang selalu ditulis
        // perekam; file yang hanya berisi baris kejadian (buatan tangan, seperti
        // di test) tetap diterima selama ada minimal satu kejadian sah.
        if t.events.is_empty() && !text.contains("# cekbekas/input-trace/v1") {
            eprintln!(
                "{path}: ini bukan rekaman cekbekas (tidak ada header \
                 `# cekbekas/input-trace/v1`, dan tidak ada baris kejadian yang sah)"
            );
            eprintln!("buat dulu: cekbekas input --record --seconds 20 --guided --save sesi.txt");
            return Err(ExitCode::from(2));
        }
        // Rekaman tersimpan membawa `guided=1` dari saat perekaman, jadi tidak
        // perlu diteruskan lewat argumen.
        eprintln!(
            "rekaman: {} kejadian, {} detik, {}",
            t.events.len(),
            t.requested_ms / 1000,
            if t.guided {
                "sesi terpandu"
            } else {
                "sesi bebas"
            }
        );
        return Ok(t);
    }

    if !a.record {
        eprintln!(
            "butuh --record (merekam langsung) atau --trace <file> (analisis rekaman).\n\
             Contoh: cekbekas input --record --seconds 20 --guided"
        );
        return Err(ExitCode::from(2));
    }

    println!("merekam {} detik. Silakan mengetik sekarang.", a.seconds);
    if a.guided {
        println!(
            "SESI TERPANDU: ketik semua huruf a-z, angka 0-9, spasi, Enter, dan Backspace \
             secara perlahan. Tombol yang tidak terkirim akan dilaporkan."
        );
    }
    let t = match recorder::record(a.seconds, a.guided) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("{err}");
            return Err(ExitCode::from(2));
        }
    };
    if t.events.is_empty() {
        eprintln!("tidak ada kejadian terekam — keyboard mungkin tidak terdeteksi");
        return Err(ExitCode::from(2));
    }
    println!("selesai: {} kejadian terekam.", t.events.len());
    Ok(t)
}

/// `cekbekas input` — rekam sesi keyboard, atau analisis rekaman yang tersimpan.
///
/// Dua mode dengan penyesalan berbeda:
///
/// - `--record --seconds N` merekam **langsung** dari keyboard, butuh manusia
///   yang mengetik di depan mesin.
/// - `--trace <file>` menganalisis rekaman yang sudah ada, bisa dijalankan
///   kapan pun dan di mesin mana pun. Ini yang membuat temuan bisa
///   dipertanggungjawabkan: rekamannya ada, bisa dikirim, bisa diperiksa ulang.
fn cmd_input(args: &[String]) -> ExitCode {
    let a = match parse_input_args(args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let trace = match acquire_trace(&a) {
        Ok(t) => t,
        Err(code) => return code,
    };

    if let Some(path) = a.save {
        let text = serialize_trace(&trace);
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("tidak bisa menulis {path}: {e}");
            return ExitCode::from(2);
        }
        println!("rekaman disimpan: {path}");
    }

    let findings = input_rules::evaluate(&trace);
    let status = if trace.events.is_empty() {
        ModuleStatus::Unavailable {
            reason: "tidak ada kejadian terekam".to_string(),
        }
    } else {
        ModuleStatus::Ok
    };
    let section = ModuleSection::from_report(&ModuleReport::new(ModuleId::Input, status, findings))
        .with_scope("kejadian_dianalisis", trace.events.len().to_string())
        .with_scope("durasi_detik", (trace.requested_ms / 1000).to_string())
        .with_scope(
            "jenis_sesi",
            if trace.guided {
                "terpandu"
            } else {
                "bebas (KEY-004 tidak dievaluasi)"
            },
        );

    // Rekaman keyboard memuat pola ketikan pengguna. Identitas mesin tidak
    // relevan untuk analisis ini, jadi laporan tetap memakai mode tersamar
    // (default) dan tidak memuat serial/UUID sama sekali.
    let r = Report::new(crate::now_rfc3339_pub(), Machine::default(), vec![section]);
    print!("{}", r.render_text());

    match (a.fail_on, crate::report::worst_severity(&r.findings())) {
        (Some(threshold), Some(w)) if w >= threshold => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

/// Tulis ulang trace ke format yang sama dengan yang dibaca parser.
///
/// Sengaja tidak memakai `Debug`: rekaman harus tetap bisa dibaca manusia dan
/// dianalisis ulang setelah disimpan, jadi formatnya harus stabil.
fn serialize_trace(trace: &cekbekas_core::rules::input::InputTrace) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("# cekbekas/input-trace/v1\n");
    let _ = writeln!(out, "# duration_ms={}", trace.requested_ms);
    let _ = writeln!(out, "# guided={}", u8::from(trace.guided));
    for e in &trace.events {
        let _ = writeln!(
            out,
            "{}{:02X}\t{}\t{}\t{:04X}",
            if e.extended { "E0-" } else { "" },
            e.scan,
            if e.up { "up" } else { "down" },
            e.at_us,
            e.vkey
        );
    }
    out
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("butuh: cekbekas verify <report>");
        return ExitCode::from(2);
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        eprintln!("tidak bisa membaca {path}");
        return ExitCode::from(2);
    };

    let Some((claimed, actual)) = Report::verify_text(&text) else {
        eprintln!("laporan tidak memuat baris digest");
        return ExitCode::from(1);
    };

    if claimed == actual {
        println!("OK  utuh: {claimed}");
        ExitCode::SUCCESS
    } else {
        println!("GAGAL  laporan sudah diubah atau tidak utuh");
        println!("  tercatat: {claimed}");
        println!("  dihitung: {actual}");
        ExitCode::from(1)
    }
}

fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (y, m, d, hh, mm) = civil_from_epoch(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}Z")
}

/// Versi publik dari [`now_rfc3339`] untuk dipakai modul probe.
pub(crate) fn now_rfc3339_pub() -> String {
    now_rfc3339()
}

/// Konversi epoch detik ke tanggal kalender UTC (algoritma Howard Hinnant).
///
/// Semua cast di sini aman karena input dibatasi ke rentang yang masuk akal:
/// tahun 1..=9999, bulan 1..=12, hari 1..=31.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
fn civil_from_epoch(secs: u64) -> (i64, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, hh, mm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_conversion_matches_known_dates() {
        assert_eq!(civil_from_epoch(0), (1970, 1, 1, 0, 0));
        assert_eq!(civil_from_epoch(1_700_000_000), (2023, 11, 14, 22, 13));
        assert_eq!(civil_from_epoch(1_765_000_000), (2025, 12, 6, 5, 46));
    }
}
