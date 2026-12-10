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
