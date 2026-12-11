//! Regresi untuk invarian yang dijaga tipe di `cekbekas-core`:
//!
//! - tidak ada `Finding` tanpa bukti, cara verifikasi, dan batas salah tuduh;
//! - `Confidence::High` wajib didukung ≥2 sumber berbeda;
//! - korelasi hanya menaikkan keyakinan, tidak menciptakan klaim baru.

use cekbekas_core::{correlate, Confidence, Evidence, Finding, FindingError, ModuleId, Severity};

fn complete_builder(id: &'static str) -> cekbekas_core::FindingBuilder {
    // Modul ditentukan dari prefiks, sama seperti aturan nyata: `IDN` = Identity.
    let module = ModuleId::from_prefix(&id[..3]).expect("prefiks id harus dikenal");
    Finding::builder(id, module, Severity::Warn, "klaim uji")
        .confidence(Confidence::Medium)
        .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
        .how_to_verify("jalankan powercfg /batteryreport")
        .false_positive("kalibrasi BMS")
}

#[test]
fn finding_without_evidence_is_rejected() {
    let err = Finding::builder("BAT-999", ModuleId::Battery, Severity::Warn, "tanpa bukti")
        .confidence(Confidence::Low)
        .how_to_verify("cek sendiri")
        .false_positive("mungkin salah")
        .build();
    assert!(
        matches!(err, Err(FindingError::UnjustifiedConfidence { .. })),
        "temuan tanpa bukti harus ditolak, dapat: {err:?}"
    );
}

#[test]
fn finding_without_verification_steps_is_rejected() {
    let err = complete_builder("BAT-998").how_to_verify("").build();
    assert_eq!(err, Err(FindingError::MissingHowToVerify));
}

#[test]
fn finding_without_false_positive_is_rejected() {
    let err = complete_builder("BAT-997").false_positive("").build();
    assert_eq!(err, Err(FindingError::MissingFalsePositive));
}

#[test]
fn high_confidence_requires_two_distinct_sources() {
    let one_source = Finding::builder("BAT-996", ModuleId::Battery, Severity::Warn, "klaim")
        .confidence(Confidence::High)
        .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
        .evidence(Evidence::new("powercfg-xml", "WearPercent", "6.21"))
        .how_to_verify("cek")
        .false_positive("batas")
        .build();
    assert_eq!(
        one_source,
        Err(FindingError::UnjustifiedConfidence {
            confidence: Confidence::High,
            sources: 1
        })
    );

    let two_sources = Finding::builder("BAT-995", ModuleId::Battery, Severity::Warn, "klaim")
        .confidence(Confidence::High)
        .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
        .evidence(Evidence::new("smbios", "BiosDate", "2021-05-21"))
        .how_to_verify("cek")
        .false_positive("batas")
        .build();
    assert!(two_sources.is_ok(), "dua sumber berbeda harus diterima");
}

#[test]
fn valid_finding_round_trips_all_fields() {
    let f = complete_builder("BAT-994").build().expect("harus valid");
    assert_eq!(f.id(), "BAT-994");
    assert_eq!(f.severity(), Severity::Warn);
    assert_eq!(f.confidence(), Confidence::Medium);
    assert_ne!(f.evidence(), &[] as &[Evidence]);
    assert_ne!(f.how_to_verify(), "");
    assert_ne!(f.false_positive(), "");
}

#[test]
fn correlation_never_invents_findings() {
    let base = [
        complete_builder("BAT-001").build().unwrap(),
        complete_builder("BAT-002").build().unwrap(),
        complete_builder("IDN-001").build().unwrap(),
    ];
    let matches = correlate::evaluate(&base);

    for m in &matches {
        for id in &m.ids {
            assert!(
                base.iter().any(|b| b.id() == *id),
                "korelasi tidak boleh menyebut id yang tidak ada: {id}"
            );
        }
    }

    // Keyakinan kesimpulan tidak boleh melebihi bukti berlapis yang ada.
    for m in &matches {
        if m.confidence == Confidence::High {
            let all_have_two_sources = m
                .ids
                .iter()
                .filter_map(|id| base.iter().find(|b| b.id() == *id))
                .all(|f| f.evidence().len() >= 2);
            assert!(
                all_have_two_sources,
                "klaim High tanpa bukti berlapis: {:?}",
                m.conclusion
            );
        }
    }
}

#[test]
fn correlation_needs_all_required_findings() {
    let partial = [
        complete_builder("BAT-001").build().unwrap(),
        complete_builder("BAT-002").build().unwrap(),
        // IDN-001 sengaja tidak ada.
    ];
    let matches = correlate::evaluate(&partial);
    assert!(
        matches.is_empty(),
        "pola tiga-finding tidak boleh cocok dengan dua finding: {matches:?}"
    );
}

/// Fixture ground truth `KEY-001` — lihat komentar di dalam file untuk apa
/// yang diklaim dan apa yang sengaja **tidak** diklaim.
///
/// Fixture ini sintetis. Rekaman asli tidak bisa diambil dari unit referensi
/// karena keyboard internalnya dinonaktifkan (`i8042prt Start=4`) dan butuh
/// reboot untuk mengaktifkan kembali. Yang diuji adalah bentuk gejalanya,
/// bukan durasi pengukuran.
#[test]
fn phantom_fixture_triggers_key_001_on_exactly_the_repeating_keys() {
    let text = include_str!("../../../fixtures/keyboard-phantom-trace.txt");
    let trace = cekbekas_core::sources::input_trace::parse(text);
    let findings = cekbekas_core::rules::input::evaluate(&trace);

    let phantom: Vec<&str> = findings
        .iter()
        .filter(|f| f.id() == "KEY-001")
        .map(cekbekas_core::Finding::claim)
        .collect();
    assert_eq!(
        phantom.len(),
        2,
        "dua tombol menggelembung di fixture ini (Y dan D), dapat {}: {phantom:?}",
        phantom.len()
    );
    // Tombol yang normal tidak boleh ikut dituduh.
    for f in &findings {
        assert!(
            !f.claim().contains("0041") && !f.claim().contains("0042"),
            "tombol normal ikut dituduh: {}",
            f.claim()
        );
    }
}

/// Auto-repeat yang sah: tombol ditahan, keyup hanya di akhir, interval lebar
/// dan konsisten. Ini kasus yang paling mudah membuat `KEY-001` salah tuduh,
/// jadi ia harus diuji sebagai penolakan, bukan hanya penerimaan.
#[test]
fn legitimate_auto_repeat_on_held_key_is_not_flagged() {
    use std::fmt::Write as _;
    let mut t = String::from("# cekbekas/input-trace/v1\n# duration_ms=5000\n# guided=0\n");
    // Tahan A: keydown pertama, lalu keydown berulang tiap ~33 ms (30 cps,
    // khas auto-repeat Windows), keyup di akhir.
    t.push_str("1E\tdown\t100000\t0041\n");
    let mut us = 133_000;
    for _ in 0..30 {
        let _ = writeln!(t, "1E\tdown\t{us}\t0041");
        us += 33_000;
    }
    let _ = writeln!(t, "1E\tup\t{us}\t0041");

    let trace = cekbekas_core::sources::input_trace::parse(&t);
    let findings = cekbekas_core::rules::input::evaluate(&trace);
    assert!(
        findings.iter().all(|f| f.id() != "KEY-001"),
        "auto-repeat sah tidak boleh dituduh phantom: {:?}",
        findings
            .iter()
            .map(cekbekas_core::Finding::claim)
            .collect::<Vec<_>>()
    );
}

/// `STO-004` hanya boleh menyala kalau **ada** tabel pembanding yang bisa
/// dirujuk. Aturan yang menuduh tanpa sumber yang bisa diperiksa pembaca adalah
/// aturan yang tidak boleh ikut rilis.
#[test]
fn sto_004_only_fires_with_a_citable_factory_source() {
    use cekbekas_core::rules::storage::{evaluate, profile_for, StorageContext};
    use cekbekas_core::sources::disk::{Bus, DiskInfo};

    // Setiap seri di tabel wajib punya URL sumber dan tanggal kurasi.
    for profile in cekbekas_core::rules::storage::FACTORY_TABLE {
        assert!(
            profile.source_url.starts_with("http"),
            "profil seri {:?} tidak menyebut sumber yang bisa dibuka pembaca",
            profile.series_patterns
        );
        assert_eq!(
            profile.curated_on.len(),
            10,
            "tanggal kurasi harus YYYY-MM-DD, dapat {:?}",
            profile.curated_on
        );
        assert!(
            !profile.config.capacities_gb.is_empty(),
            "profil tanpa kapasitas pembanding tidak bisa menuduh apa pun"
        );
    }

    let disk = DiskInfo {
        model: "SanDisk SD9SN8W128G1102".to_string(),
        size_bytes: 128_034_708_480,
        bus: Some(Bus::Sata),
        ..DiskInfo::default()
    };
    let findings = evaluate(&StorageContext {
        series: "TM2039".to_string(),
        disks: vec![disk.clone()],
    });
    assert_eq!(findings.len(), 1);

    // Bukti wajib memuat sumber kurasi, supaya pembaca laporan bisa memeriksa
    // tabel yang dipakai — bukan mempercayai aplikasi.
    let fields: Vec<&str> = findings[0].evidence().iter().map(|e| e.field).collect();
    assert!(fields.contains(&"source"), "bukti tanpa sumber: {fields:?}");

    // Seri yang tidak ada di tabel tidak pernah menghasilkan temuan.
    let unknown = evaluate(&StorageContext {
        series: "ThinkPad X1".to_string(),
        disks: vec![disk],
    });
    assert_eq!(unknown.len(), 0, "tanpa tabel pembanding, harus diam");
    assert!(profile_for("ThinkPad X1").is_none());
}

/// Drive USB bukan bagian dari konfigurasi pabrik laptop. Kalau aturan ini
/// salah, laporan akan menuduh unit tentang flashdisk yang ditancapkan
/// pemeriksa sendiri.
#[test]
fn sto_004_ignores_external_usb_drives() {
    use cekbekas_core::rules::storage::{evaluate, StorageContext};
    use cekbekas_core::sources::disk::{Bus, DiskInfo};

    let usb = DiskInfo {
        model: "SanDisk Cruzer Blade".to_string(),
        size_bytes: 32_000_000_000,
        bus: Some(Bus::Usb),
        ..DiskInfo::default()
    };
    let findings = evaluate(&StorageContext {
        series: "TM2039".to_string(),
        disks: vec![usb],
    });
    assert_eq!(findings.len(), 0);
}
