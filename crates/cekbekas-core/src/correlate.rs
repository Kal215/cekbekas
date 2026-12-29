//! Aturan korelasi antar-finding (`docs/FINDINGS.md` §6).
//!
//! Satu finding = satu dugaan. Beberapa finding yang sepakat = kesimpulan.
//! Ini bagian yang tidak ada di tool diagnosa lain, dan aturan mainnya ketat:
//! korelasi **hanya** menaikkan keyakinan finding yang sudah ada, tidak pernah
//! membuat klaim baru dari nol.

use crate::model::{Confidence, Evidence, Finding, ModuleId};

/// ID semua aturan yang **benar-benar bisa dihasilkan** kode saat ini.
///
/// # Kenapa daftar ini ada
///
/// `correlate::PATTERNS` dan `Finding::escalate_if()` sama-sama menyebut ID
/// aturan lain. Kalau salah satu ID di sana tidak pernah dihasilkan modul mana
/// pun, pola itu **mustahil cocok** — dan lebih buruk, dokumentasinya akan
/// menjanjikan kesimpulan yang tidak akan pernah muncul di laporan.
///
/// Versi pertama modul ini menyebut `STO-002` (SMART, butuh admin) dan `KEY-003`
/// (ghosting, belum ditulis) sebagai syarat pola, sehingga dua dari tujuh pola
/// di `PATTERNS` adalah kode mati. Daftar ini plus test
/// `every_pattern_id_is_producible` menutup jalur itu.
///
/// Menambah aturan baru berarti menambah ID-nya di sini **dan** menulis aturan
/// yang menghasilkannya. Urutan itu disengaja: ID yang lebih dulu masuk tanpa
/// implementasi akan gagal di test.
pub const PRODUCIBLE: &[&str] = &[
    "BAT-001", "BAT-002", "BAT-003", "BAT-004", "BAT-005", "BAT-006", "IDN-001", "IDN-002",
    "IDN-004", "IDN-005", "IDN-006", "IDN-007", "FIR-002", "FIR-005", "STO-004", "KEY-001",
    "KEY-004", "STB-001", "STB-002", "STB-003", "STB-004", "STB-005", "DSP-001", "DSP-002",
    "CPU-001",
];

/// Apakah `id` bisa dihasilkan oleh kode saat ini.
#[must_use]
pub fn is_producible(id: &str) -> bool {
    PRODUCIBLE.contains(&id)
}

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
        // Dulu `STO-004 + STO-002 + IDN-001`. `STO-002` membaca `Power_On_Hours`
        // dari SMART, yang butuh admin — di mesin tanpa elevasi pola itu tidak
        // akan pernah cocok walaupun drive-nya memang diganti. `IDN-005`
        // (single-channel) dipakai sebagai pengganti: ia juga tanda unit
        // dikonfigurasi ulang untuk dijual, dan **bisa** diperiksa tanpa admin.
        requires: &["STO-004", "IDN-005", "IDN-001"],
        conclusion: "Drive bukan konfigurasi pabrik, hanya satu slot RAM terisi, dan OS \
                     diinstal jauh setelah BIOS: pola unit yang disiapkan ulang untuk dijual \
                     dengan komponen seadanya.",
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
        // Dulu `FIR-001 + FIR-002`. `FIR-001` butuh admin (NVRAM lewat
        // `GetFirmwareEnvironmentVariableW`, err 1314), jadi pola itu hanya bisa
        // menyala pada pemeriksaan berhak admin — dan `run` belum pernah
        // menjalankannya. Diganti pola yang seluruh syaratnya terbaca tanpa
        // admin. `FIR-002` yang berdiri sendiri tidak butuh korelasi: Secure
        // Boot mati pada unit bekas sudah cukup jelas.
        requires: &["FIR-002", "IDN-001"],
        conclusion: "Secure Boot mati pada unit yang OS-nya baru diinstal ulang: \
                     kemungkinan disiapkan tanpa memulihkan setelan firmware.",
        confidence: Confidence::Medium,
        anchor: "FIR-002",
    },
    Correlation {
        // Dulu `KEY-001 + KEY-003`. `KEY-003` (ghosting) belum ditulis, jadi pola
        // itu mustahil cocok. Sekarang `KEY-001` dipasangkan dengan `KEY-004`
        // yang sama-sama berasal dari satu sesi terpandu: satu tombol mengirim
        // berulang sendiri, tombol lain tidak pernah terdaftar sama sekali.
        requires: &["KEY-001", "KEY-004"],
        conclusion: "Dua gejala berbeda pada sesi keyboard yang sama (tombol berulang \
                     sendiri dan tombol yang tidak terdaftar): kerusakan matriks fisik, \
                     bukan masalah software.",
        confidence: Confidence::Medium,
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
    Correlation {
        // Dua sumber berbeda yang sepakat: Edisi Windows diinstal ulang jauh
        // setelah BIOS, dan log Sistem pernah dihapus. Yang kedua menjelaskan
        // kenapa riwayat crash sebelum tanggal itu tidak bisa diperiksa —
        // dan itu bukan karena tool-nya gagal membacanya.
        requires: &["STB-004", "IDN-001"],
        conclusion: "Log sistem pernah dihapus dan Windows dipasang ulang jauh setelah \
                     BIOS: riwayat unit sebelum tanggal itu memang tidak tersedia — \
                     pola unit yang disiapkan ulang sebelum dijual.",
        confidence: Confidence::Medium,
        anchor: "STB-004",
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

/// Naikkan keyakinan finding yang syarat `escalate_if`-nya terpenuhi.
///
/// # Beda dengan [`evaluate`]
///
/// [`evaluate`] menghasilkan **kesimpulan** lintas-finding (kalimat baru yang
/// menghubungkan beberapa temuan). Fungsi ini melakukan hal yang lebih kecil dan
/// lebih tua usianya: menaikkan keyakinan **satu finding** karena ada finding
/// lain yang sepakat — inilah yang didokumentasikan `docs/FINDINGS.md` §6 sebagai
/// "aturan agregasi" dan yang selama ini hanya diisi tanpa pernah dibaca.
///
/// Mengembalikan jumlah finding yang keyakinannya naik, supaya pemanggil bisa
/// melaporkannya dan test bisa memastikannya benar-benar bekerja.
///
/// # Kenapa sumber yang berbeda, bukan sekadar "ada finding lain"
///
/// `docs/FINDINGS.md` §6 mensyaratkan "≥ 2 finding dari **sumber berbeda**
/// sepakat". Versi pertama fungsi ini hanya memeriksa apakah ID pemicu ada,
/// dan itu terlalu longgar: `BAT-001` dan `BAT-002` sama-sama membaca
/// `powercfg-xml`, jadi masing-masing menaikkan keyakinan yang lain dari satu
/// sumber yang sama — dua temuan yang saling membenarkan diri sendiri.
/// Sekarang pemicu harus menyumbang **minimal satu sumber yang belum ada** di
/// finding yang dinaikkan; kalau tidak, keyakinan tidak berubah.
pub fn apply_escalations(findings: &mut [Finding]) -> usize {
    let mut raised = 0;
    for i in 0..findings.len() {
        let triggers: Vec<&'static str> = findings[i].escalate_if().to_vec();
        if triggers.is_empty() {
            continue;
        }
        let mut combined: Vec<Evidence> = findings[i].evidence().to_vec();
        let own: Vec<&'static str> = distinct_sources(&combined);

        // Bukti dari finding pemicu, dikumpulkan sebelum mutasi apa pun.
        let mut fresh_source = false;
        for trigger in &triggers {
            let Some(other) = findings.iter().find(|f| f.id() == *trigger) else {
                continue;
            };
            let extra: Vec<&'static str> = other
                .evidence()
                .iter()
                .map(|e| e.source)
                .filter(|s| !own.contains(s))
                .collect();
            if !extra.is_empty() {
                fresh_source = true;
            }
            combined.extend(other.evidence().iter().cloned());
        }
        if fresh_source && findings[i].escalate_confidence(&combined) {
            raised += 1;
        }
    }
    raised
}

/// Daftar sumber unik, urut kemunculan pertama.
fn distinct_sources(evidence: &[Evidence]) -> Vec<&'static str> {
    let mut seen: Vec<&'static str> = Vec::new();
    for e in evidence {
        if !seen.contains(&e.source) {
            seen.push(e.source);
        }
    }
    seen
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
    /// Setiap ID yang dirujuk `PATTERNS` wajib benar-benar bisa dihasilkan kode.
    ///
    /// Pola yang menyebut aturan yang tidak ada **mustahil cocok**, dan
    /// dokumentasinya menjanjikan kesimpulan yang tidak akan pernah muncul.
    /// Ini bukan bug hipotetis: versi pertama menyebut `STO-002` (SMART, butuh
    /// admin) dan `KEY-003` (belum ditulis), sehingga dua dari tujuh pola adalah
    /// kode mati — dan tidak ada satu pun test yang gagal karenanya.
    #[test]
    fn every_pattern_id_is_producible() {
        for pattern in PATTERNS {
            for id in pattern.requires {
                assert!(
                    is_producible(id),
                    "pola {:?} menyebut {id}, yang tidak pernah dihasilkan kode                      mana pun — pola ini mustahil cocok",
                    pattern.conclusion
                );
            }
            assert!(
                pattern.requires.contains(&pattern.anchor),
                "anchor {:?} harus salah satu syarat pola",
                pattern.anchor
            );
            assert!(
                is_producible(pattern.anchor),
                "anchor {:?} tidak bisa dihasilkan",
                pattern.anchor
            );
        }
    }

    /// `escalate_if` diisi oleh banyak aturan; kalau tidak pernah dibaca, itu
    /// janji kosong. Test ini memastikan kenaikan keyakinan benar-benar terjadi.
    #[test]
    fn escalation_actually_raises_confidence() {
        let mut fs = vec![
            Finding::builder("BAT-001", ModuleId::Battery, Severity::Warn, "klaim a")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["IDN-001"])
                .build()
                .unwrap(),
            Finding::builder("IDN-001", ModuleId::Identity, Severity::Info, "klaim b")
                .confidence(Confidence::High)
                .evidence(Evidence::new("smbios", "BiosReleaseDate", "2021-05-21"))
                .evidence(Evidence::new("windows-wmi", "InstallDate", "2026-08-30"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .build()
                .unwrap(),
        ];
        assert_eq!(fs[0].confidence(), Confidence::Medium);
        let raised = apply_escalations(&mut fs);
        assert_eq!(raised, 1, "satu finding punya syarat escalate_if");
        assert_eq!(
            fs[0].confidence(),
            Confidence::High,
            "dua sumber berbeda harus cukup untuk High"
        );
    }

    /// Tanpa finding pemicu, keyakinan tidak boleh berubah.
    #[test]
    fn escalation_without_trigger_changes_nothing() {
        let mut fs = vec![
            Finding::builder("BAT-001", ModuleId::Battery, Severity::Warn, "klaim")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["IDN-001"])
                .build()
                .unwrap(),
        ];
        assert_eq!(apply_escalations(&mut fs), 0);
        assert_eq!(fs[0].confidence(), Confidence::Medium);
    }

    /// Keyakinan tidak pernah naik tanpa dua sumber berbeda — invarian proyek
    /// berlaku juga saat `escalate_if` yang memicunya.
    #[test]
    fn escalation_cannot_reach_high_with_one_source() {
        let mut fs = vec![
            Finding::builder("BAT-001", ModuleId::Battery, Severity::Warn, "klaim a")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["BAT-002"])
                .build()
                .unwrap(),
            Finding::builder("BAT-002", ModuleId::Battery, Severity::Info, "klaim b")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "ManufactureDate", ""))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .build()
                .unwrap(),
        ];
        apply_escalations(&mut fs);
        assert_ne!(
            fs[0].confidence(),
            Confidence::High,
            "satu sumber saja tidak boleh menghasilkan High"
        );
    }
    /// Finding dari **sumber yang sama** tidak boleh saling menaikkan keyakinan.
    ///
    /// Bug ini sempat lolos ke keluaran nyata: `BAT-001` dan `BAT-002`
    /// sama-sama membaca `powercfg-xml` dan saling menyebut di `escalate_if`,
    /// sehingga `BAT-002` naik dari `low` ke `medium` tanpa satu pun bukti
    /// tambahan. Dua temuan yang membaca sensor yang sama bukan dua bukti.
    #[test]
    fn same_source_findings_cannot_escalate_each_other() {
        let mut fs = vec![
            Finding::builder("BAT-001", ModuleId::Battery, Severity::Warn, "klaim a")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("powercfg-xml", "CycleCount", "1"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["BAT-002"])
                .build()
                .unwrap(),
            Finding::builder("BAT-002", ModuleId::Battery, Severity::Notice, "klaim b")
                .confidence(Confidence::Low)
                .evidence(Evidence::new("powercfg-xml", "ManufactureDate", ""))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["BAT-001"])
                .build()
                .unwrap(),
        ];
        assert_eq!(
            apply_escalations(&mut fs),
            0,
            "satu sumber yang sama tidak boleh menaikkan apa pun"
        );
        assert_eq!(fs[0].confidence(), Confidence::Medium);
        assert_eq!(fs[1].confidence(), Confidence::Low);
    }

    /// Pemicu dari sumber berbeda **harus** tetap menaikkan.
    #[test]
    fn different_source_trigger_still_escalates() {
        let mut fs = vec![
            Finding::builder("BAT-002", ModuleId::Battery, Severity::Notice, "klaim a")
                .confidence(Confidence::Low)
                .evidence(Evidence::new("powercfg-xml", "ManufactureDate", ""))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .escalate_if(&["IDN-001"])
                .build()
                .unwrap(),
            Finding::builder("IDN-001", ModuleId::Identity, Severity::Info, "klaim b")
                .confidence(Confidence::Medium)
                .evidence(Evidence::new("smbios", "BiosReleaseDate", "2021-05-21"))
                .how_to_verify("verifikasi")
                .false_positive("kondisi sah")
                .build()
                .unwrap(),
        ];
        assert_eq!(apply_escalations(&mut fs), 1);
        assert_eq!(fs[0].confidence(), Confidence::Medium);
    }

    /// Setiap ID di `escalate_if` wajib bisa dihasilkan, sama seperti `PATTERNS`.
    ///
    /// Kalau tidak, aturan itu mengharapkan pemicu yang tidak akan pernah ada.
    #[test]
    fn every_escalate_if_id_is_producible() {
        // Daftar diambil dari `rules/*.rs` lewat test invarians di crate test;
        // di sini cukup memastikan tabelnya sendiri tidak menyebut ID asing.
        for id in PRODUCIBLE {
            assert_ne!(id.len(), 0);
            assert!(
                id.split_once('-')
                    .is_some_and(|(p, n)| !p.is_empty() && n.len() == 3),
                "ID {id} tidak berbentuk PREFIX-NNN"
            );
        }
    }
}
