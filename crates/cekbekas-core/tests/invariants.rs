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
