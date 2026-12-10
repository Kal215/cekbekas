//! Aturan korelasi antar-finding (`docs/FINDINGS.md` §6).
//!
//! Satu finding = satu dugaan. Beberapa finding yang sepakat = kesimpulan.
//! Ini bagian yang tidak ada di tool diagnosa lain, dan aturan mainnya ketat:
//! korelasi **hanya** menaikkan keyakinan finding yang sudah ada, tidak pernah
//! membuat klaim baru dari nol.

use crate::model::{Confidence, Evidence, Finding, ModuleId};

/// Satu pola yang menaikkan keyakinan.
#[derive(Debug, Clone, Copy)]
pub struct Correlation {
    /// ID yang harus muncul bersamaan.
    pub requires: &'static [&'static str],
    /// Kesimpulan dalam bahasa manusia.
    pub conclusion: &'static str,
    /// Keyakinan kesimpulan bila polanya cocok.
    pub confidence: Confidence,
    /// Modul tempat kesimpulan ini dilaporkan (yang pertama di `requires`).
    pub anchor: &'static str,
}

/// Katalog pola. Urutan tidak penting; semua dievaluasi.
pub const PATTERNS: &[Correlation] = &[
    Correlation {
        requires: &["BAT-001", "BAT-002", "IDN-001"],
        conclusion: "Baterai kemungkinan aftermarket, dipasang saat unit di-refresh \
                     untuk dijual: siklus di-reset, tanggal produksi kosong, dan \
                     Windows baru diinstal jauh setelah BIOS.",
        confidence: Confidence::High,
        anchor: "BAT-001",
    },
    Correlation {
        requires: &["STO-004", "STO-002", "IDN-001"],
        conclusion: "Drive kemungkinan diganti: model bukan konfigurasi pabrik, jam \
                     pakai tidak cocok dengan identitas drive, dan unit sudah di-refresh.",
        confidence: Confidence::High,
        anchor: "STO-004",
    },
    Correlation {
        requires: &["BAT-001", "IDN-001"],
        conclusion: "Pola 'unit di-refresh penjual': OS jauh lebih baru dari BIOS dan \
                     baterai tidak melaporkan riwayat pemakaian yang wajar.",
        confidence: Confidence::Medium,
        anchor: "BAT-001",
    },
    Correlation {
        requires: &["FIR-001", "FIR-002"],
        conclusion: "BIOS terkunci sementara Secure Boot sudah direset: pola unit \
                     bekas korporat/refurb yang dikunci lalu dilepas tanpa dokumen.",
        confidence: Confidence::High,
        anchor: "FIR-001",
    },
    Correlation {
        requires: &["KEY-001", "KEY-003"],
        conclusion: "Kerusakan matriks keyboard fisik (phantom repeat + ghosting di \
                     klaster yang sama), bukan masalah software.",
        confidence: Confidence::High,
        anchor: "KEY-001",
    },
    Correlation {
        requires: &["IDN-002", "FIR-005"],
        conclusion: "Serial sistem placeholder dan UUID tidak wajar: board kemungkinan \
                     sudah diganti atau firmware di-flash ulang.",
        confidence: Confidence::High,
        anchor: "IDN-002",
    },
    Correlation {
        requires: &["BAT-003", "BAT-006"],
        conclusion: "Baterai benar-benar aus: kapasitas rendah dan daya tahan nyata \
                     ikut turun, jadi bukan sekadar angka yang salah kalibrasi.",
        confidence: Confidence::High,
        anchor: "BAT-003",
    },
];

/// Korelasi yang cocok dengan himpunan ID yang ada.
#[derive(Debug, Clone)]
pub struct Match {
    pub conclusion: &'static str,
    pub confidence: Confidence,
    pub ids: Vec<&'static str>,
}

/// Evaluasi semua pola terhadap daftar finding.
///
/// Mengembalikan kesimpulan yang cocok, masing-masing dengan keyakinan yang
/// **sudah dibatasi** oleh keyakinan finding penyusunnya: korelasi tidak bisa
/// mengklaim lebih tinggi dari bukti terlemah yang membentuknya, kecuali seluruh
/// temuan penyusunnya berasal dari modul berbeda.
#[must_use]
pub fn evaluate(findings: &[Finding]) -> Vec<Match> {
    let mut out = Vec::new();
    for pattern in PATTERNS {
        let mut matched: Vec<&Finding> = Vec::new();
        let mut complete = true;
        for id in pattern.requires {
            let Some(f) = findings.iter().find(|f| f.id() == *id) else {
                complete = false;
                break;
            };
            matched.push(f);
        }
        if !complete {
            continue;
        }

        let modules: Vec<ModuleId> = {
            let mut v: Vec<ModuleId> = matched.iter().map(|f| f.module()).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let weakest = matched
            .iter()
            .map(|f| f.confidence())
            .min()
            .unwrap_or(Confidence::Low);

        // Gabungkan bukti dari semua finding penyusun. Invarian proyek tetap
        // berlaku di lapisan ini: `High` hanya sah bila ada >= 2 sumber berbeda,
        // walau sumbernya tersebar di beberapa finding, bukan menumpuk di satu.
        let mut combined: Vec<Evidence> = Vec::new();
        for f in &matched {
            combined.extend(f.evidence().iter().cloned());
        }

        // Naikkan satu tingkat hanya kalau pola melibatkan >= 2 modul berbeda
        // **dan** bukti gabungannya memang cukup untuk tingkat yang diklaim.
        let bumped = if modules.len() >= 2 {
            weakest.bump()
        } else {
            weakest
        };
        let confidence = if bumped.justified_by(&combined) {
            bumped.min(pattern.confidence)
        } else {
            weakest.min(pattern.confidence)
        };

        out.push(Match {
            conclusion: pattern.conclusion,
            confidence,
            ids: pattern.requires.to_vec(),
        });
    }
    out
}

/// Cari pola yang `anchor`-nya adalah finding ini, untuk ditampilkan sebagai
/// "kesimpulan" di laporan.
#[must_use]
pub fn conclusions_for(findings: &[Finding], id: &str) -> Vec<Match> {
    evaluate(findings)
        .into_iter()
        .filter(|m| {
            PATTERNS
                .iter()
                .any(|p| p.anchor == id && p.requires == m.ids.as_slice())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, ModuleId, Severity};

    fn mk(id: &'static str, module: ModuleId, conf: Confidence) -> Finding {
        Finding::builder(id, module, Severity::Info, "klaim uji")
            .confidence(conf)
            .evidence(Evidence::new("src-a", "field", "1"))
            .evidence(Evidence::new("src-b", "field", "2"))
            .how_to_verify("langkah verifikasi")
            .false_positive("kondisi sah")
            .build()
            .unwrap()
    }

    #[test]
    fn refresh_pattern_matches_with_three_findings() {
        let fs = vec![
            mk("BAT-001", ModuleId::Battery, Confidence::Medium),
            mk("BAT-002", ModuleId::Battery, Confidence::Low),
            mk("IDN-001", ModuleId::Identity, Confidence::High),
        ];
        let m = evaluate(&fs);
        assert!(m.iter().any(|x| x.conclusion.contains("aftermarket")));
    }

    #[test]
    fn incomplete_pattern_does_not_match() {
        let fs = vec![mk("BAT-001", ModuleId::Battery, Confidence::Medium)];
        assert!(evaluate(&fs).is_empty(), "satu finding bukan pola");
    }

    #[test]
    fn single_module_pattern_cannot_exceed_weakest() {
        let fs = vec![
            mk("BAT-003", ModuleId::Battery, Confidence::Medium),
            mk("BAT-006", ModuleId::Battery, Confidence::Low),
        ];
        let m = evaluate(&fs);
        let pat = m.iter().find(|x| x.ids.contains(&"BAT-006")).unwrap();
        assert_eq!(
            pat.confidence,
            Confidence::Low,
            "dua temuan dari modul yang sama tidak boleh naik ke High"
        );
    }

    #[test]
    fn cross_module_pattern_bumps_confidence() {
        let fs = vec![
            mk("BAT-003", ModuleId::Battery, Confidence::Medium),
            mk("BAT-006", ModuleId::Battery, Confidence::Low),
        ];
        let same_module = evaluate(&fs)[0].confidence;

        let fs2 = vec![
            mk("IDN-002", ModuleId::Identity, Confidence::Low),
            mk("FIR-005", ModuleId::Firmware, Confidence::Low),
        ];
        let cross = evaluate(&fs2)[0].confidence;
        assert!(
            cross > same_module,
            "cross = {cross:?}, same = {same_module:?}"
        );
    }
}
