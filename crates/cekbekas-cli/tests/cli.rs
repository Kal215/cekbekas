//! Uji integrasi: jalankan binary seperti pemakai sungguhan, lalu periksa
//! keluarannya. Yang diuji di sini adalah janji produk, bukan detail internal:
//!
//! - laporan selalu memuat bukti, cara verifikasi sendiri, dan batas;
//! - laporan yang tidak diubah lolos `verify`;
//! - satu karakter diubah membuat `verify` menolak.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    // `CARGO_BIN_EXE_<name>` diisi cargo untuk test integrasi.
    PathBuf::from(env!("CARGO_BIN_EXE_cekbekas"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn workdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("cekbekas-it-{}", std::process::id()));
    std::fs::create_dir_all(&d).expect("buat direktori kerja");
    d
}

#[test]
fn battery_command_reports_evidence_and_limits() {
    let out = Command::new(bin())
        .args([
            "battery",
            "--report",
            fixture("battery-report.xml").to_str().unwrap(),
            "--age-years",
            "5.5",
        ])
        .output()
        .expect("binary harus bisa dijalankan");
    assert!(out.status.success(), "exit harus 0 tanpa --fail-on");

    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("BAT-001"),
        "temuan siklus tidak konsisten hilang"
    );
    assert!(
        text.contains("powercfg-xml.CycleCount = 1"),
        "bukti mentah hilang"
    );
    assert!(
        text.contains("cek sendiri:"),
        "cara verifikasi sendiri hilang"
    );
    assert!(
        text.contains("salah tuduh bila:"),
        "batas false positive hilang"
    );
    assert!(text.contains("Yang TIDAK diperiksa"), "daftar batas hilang");
    assert!(text.contains("digest: sha256:"), "digest hilang");
}

#[test]
fn report_verifies_and_detects_tampering() {
    let dir = workdir();
    let report = dir.join("report.txt");

    let out = Command::new(bin())
        .args([
            "battery",
            "--report",
            fixture("battery-report.xml").to_str().unwrap(),
            "--age-years",
            "5.5",
        ])
        .output()
        .expect("binary harus bisa dijalankan");
    std::fs::write(&report, &out.stdout).expect("tulis laporan");

    // 1. Laporan asli harus lolos.
    let ok = Command::new(bin())
        .args(["verify", report.to_str().unwrap()])
        .output()
        .expect("jalankan verify");
    assert!(ok.status.success(), "laporan utuh harus lolos verify");
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK"));

    // 2. Satu angka diubah harus ketahuan.
    let original = String::from_utf8_lossy(&out.stdout).to_string();
    let tampered = original.replace("6.21%", "0.21%");
    assert_ne!(original, tampered, "prasyarat: penggantian harus terjadi");
    let tampered_path = dir.join("tampered.txt");
    std::fs::write(&tampered_path, tampered).expect("tulis laporan palsu");

    let bad = Command::new(bin())
        .args(["verify", tampered_path.to_str().unwrap()])
        .output()
        .expect("jalankan verify");
    assert!(!bad.status.success(), "laporan palsu harus ditolak");
    assert!(String::from_utf8_lossy(&bad.stdout).contains("GAGAL"));
}

#[test]
fn fail_on_warn_changes_exit_code() {
    let xml = fixture("battery-report.xml");
    let xml = xml.to_str().unwrap();
    let base = ["battery", "--report", xml, "--age-years", "5.5"];

    // Ada temuan WARN (BAT-001) → exit 1 bila diminta gagal pada warn.
    let strict = Command::new(bin())
        .args(base)
        .args(["--fail-on", "warn"])
        .output()
        .unwrap();
    assert_eq!(strict.status.code(), Some(1));

    // Tidak ada CRITICAL → exit 0.
    let loose = Command::new(bin())
        .args(base)
        .args(["--fail-on", "critical"])
        .output()
        .unwrap();
    assert_eq!(loose.status.code(), Some(0));
}

#[test]
fn unknown_command_exits_two() {
    let out = Command::new(bin()).arg("tidak-ada").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn missing_report_file_is_an_error_not_a_panic() {
    let out = Command::new(bin())
        .args(["battery", "--report", "file-yang-tidak-ada.xml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("tidak bisa membaca"),
        "pesan error harus jelas: {err}"
    );
    assert!(!err.contains("panicked"), "tidak boleh panic");
}

/// File yang bukan laporan baterai harus ditolak sebagai salah pengguna.
///
/// Bug nyata yang ditemukan lewat ujian CLI: `battery --report sampah.xml`
/// mencetak laporan lengkap berstatus `[battery] unavailable` dengan pesan
/// "no <Batteries> block in report" lalu **exit 0**. Pemakai bisa menyimpulkan
/// "baterainya tidak bisa diperiksa" padahal yang salah adalah file yang mereka
/// tunjuk — dan file yang salah tidak pernah bisa diperbaiki dengan menaikkan
/// hak akses.
#[test]
fn garbage_battery_report_is_a_user_error() {
    let dir = workdir();
    let bad = dir.join("sampah.xml");
    std::fs::write(&bad, "ini bukan xml sama sekali").unwrap();

    let out = Command::new(bin())
        .args(["battery", "--report", bad.to_str().unwrap()])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "file salah harus exit 2, bukan laporan exit 0"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("bukan laporan"),
        "pesan harus menyebut apa yang salah: {err}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "tidak boleh ada laporan yang dicetak untuk file yang salah"
    );
}

/// File yang bukan rekaman keyboard juga harus ditolak, bukan dilaporkan
/// sebagai "0 kejadian" — dua hal yang maknanya sangat berbeda bagi pemakai.
#[test]
fn garbage_input_trace_is_a_user_error() {
    let dir = workdir();
    let bad = dir.join("bukan-rekaman.txt");
    std::fs::write(&bad, "halo ini teks biasa\n").unwrap();

    let out = Command::new(bin())
        .args(["input", "--trace", bad.to_str().unwrap()])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("bukan rekaman"), "pesan harus jelas: {err}");
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "tidak boleh ada laporan untuk file yang salah"
    );
}

/// Rekaman sah tapi tanpa kejadian tetap harus diterima: header ada, isinya nol.
/// Kalau ini ikut ditolak, sistem yang benar-benar tidak mendeteksi keyboard
/// (mis. unit tanpa keyboard) akan mendapat pesan "file salah" — salah tuduh
/// ke arah sebaliknya.
#[test]
fn valid_trace_with_zero_events_is_still_a_report() {
    let dir = workdir();
    let f = dir.join("kosong-sah.txt");
    std::fs::write(
        &f,
        "# cekbekas/input-trace/v1\n# duration_ms=20000\n# guided=0\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["input", "--trace", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rekaman sah tanpa kejadian harus exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("[input]"));
}

/// `--age-years` yang tidak valid harus ditolak, bukan diabaikan.
///
/// Bug nyata: `--age-years abc` dianggap "tidak diberi umur", sehingga BAT-001
/// (siklus vs umur perangkat) tidak berjalan tanpa satu pun peringatan. Pemakai
/// yang salah ketik mendapat laporan yang tampak normal — hasilnya kurang,
/// tapi tidak ada yang memberi tahu.
#[test]
fn invalid_age_years_is_rejected() {
    let xml = fixture("battery-report.xml");
    let xml = xml.to_str().unwrap();
    for bad in ["abc", "", "NaN", "inf", "-1"] {
        let out = Command::new(bin())
            .args(["battery", "--report", xml, "--age-years", bad])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "--age-years {bad:?} harus ditolak"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("angka tahun"),
            "pesan harus menyebut yang diharapkan: {err}"
        );
    }
    // Nilai sah tetap jalan dan BAT-001 muncul.
    let ok = Command::new(bin())
        .args(["battery", "--report", xml, "--age-years", "5.5"])
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(String::from_utf8_lossy(&ok.stdout).contains("BAT-001"));
}
