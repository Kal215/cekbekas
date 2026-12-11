//! Aturan keyboard/input: `KEY-001`, `KEY-004` (lihat `docs/FINDINGS.md` §5).
//!
//! # Kenapa modul ini ada
//!
//! Tool diagnosa lain memeriksa keyboard dengan cara "tekan semua tombol, kalau
//! ada respons berarti OK". Itu menjawab pertanyaan yang salah. Kerusakan yang
//! sebenarnya terjadi pada laptop bekas — terutama membran yang sudah lembap,
//! debu, atau matriks yang mulai retak — tidak membuat tombol mati total.
//! Gejalanya **pola**: karakter yang berulang tanpa ditekan berulang, satu
//! tombol yang kadang tidak terdaftar, atau tombol yang butuh dua kali tekan.
//!
//! Karena itu modul ini bekerja pada **trace**: urutan `keydown`/`keyup` dengan
//! timestamp per scancode, direkam dari Raw Input. Yang dicari bukan "tombol
//! mati", tapi pola statistik yang tidak mungkin muncul dari jari manusia.
//!
//! # Batas yang harus diakui
//!
//! Trace hanya membuktikan apa yang terjadi **selama rekaman**. Keyboard yang
//! rusak 1 dari 50 tekan tidak akan tertangkap dalam sesi 30 detik. Karena itu
//! setiap temuan di sini membawa catatan durasi rekaman, dan `KEY-004` (tombol
//! mati) sengaja dibuat `Notice` — tidak adanya bukti bukan bukti tidak adanya
//! masalah.

use crate::model::{Confidence, Evidence, Finding, ModuleId, Severity};

/// Sumber nama bukti.
pub const SOURCE_TRACE: &str = "raw-input-trace";

/// Satu kejadian tombol dari Raw Input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    /// Scancode set 1 (make code), mis. `0x1E` untuk `A`.
    ///
    /// Disimpan bersama `e0` karena `E0 1C` (`NumpadEnter`) dan `1C` (`Enter`)
    /// adalah tombol fisik berbeda dengan scancode dasar sama.
    pub scan: u8,
    /// Apakah ini extended key (prefix `E0`).
    pub extended: bool,
    /// `true` = keyup, `false` = keydown.
    pub up: bool,
    /// Timestamp relatif awal rekaman, dalam mikrodetik.
    pub at_us: u64,
    /// Virtual-key code dari Windows, untuk memetakan ke nama tombol.
    pub vkey: u16,
}

impl KeyEvent {
    /// Kunci identitas tombol: scancode + flag extended.
    #[must_use]
    pub const fn code(&self) -> KeyCode {
        KeyCode {
            scan: self.scan,
            extended: self.extended,
        }
    }
}

/// Identitas fisik satu tombol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyCode {
    pub scan: u8,
    pub extended: bool,
}

impl KeyCode {
    /// Label pendek yang bisa dicocokkan pembaca laporan dengan keyboard fisik.
    ///
    /// Sengaja memakai scancode, bukan nama huruf: scancode adalah yang benar-
    /// benar terkirim, dan pembaca bisa memverifikasinya sendiri dengan
    /// keyboard tester apa pun. Nama huruf ditambahkan hanya kalau `vkey`
    /// menunjukkannya.
    #[must_use]
    pub fn label(&self, vkey: u16) -> String {
        let base = if self.extended {
            format!("E0-{:02X}", self.scan)
        } else {
            format!("{:02X}", self.scan)
        };
        let name = vkey_name(vkey);
        if name.is_empty() {
            base
        } else {
            format!("{base} ({name})")
        }
    }
}

/// Nama pendek untuk virtual-key yang umum. Kosong bila tidak dikenal.
fn vkey_name(vkey: u16) -> &'static str {
    match vkey {
        0x08 => "Backspace",
        0x09 => "Tab",
        0x0D => "Enter",
        0x10 => "Shift",
        0x11 => "Ctrl",
        0x12 => "Alt",
        0x13 => "Pause",
        0x14 => "CapsLock",
        0x1B => "Esc",
        0x20 => "Space",
        0x21 => "PgUp",
        0x22 => "PgDn",
        0x23 => "End",
        0x24 => "Home",
        0x25 => "Left",
        0x26 => "Up",
        0x27 => "Right",
        0x28 => "Down",
        0x2C => "PrtSc",
        0x2D => "Insert",
        0x2E => "Delete",
        0x30 => "0",
        0x31 => "1",
        0x32 => "2",
        0x33 => "3",
        0x34 => "4",
        0x35 => "5",
        0x36 => "6",
        0x37 => "7",
        0x38 => "8",
        0x39 => "9",
        0x41 => "A",
        0x42 => "B",
        0x43 => "C",
        0x44 => "D",
        0x45 => "E",
        0x46 => "F",
        0x47 => "G",
        0x48 => "H",
        0x49 => "I",
        0x4A => "J",
        0x4B => "K",
        0x4C => "L",
        0x4D => "M",
        0x4E => "N",
        0x4F => "O",
        0x50 => "P",
        0x51 => "Q",
        0x52 => "R",
        0x53 => "S",
        0x54 => "T",
        0x55 => "U",
        0x56 => "V",
        0x57 => "W",
        0x58 => "X",
        0x59 => "Y",
        0x5A => "Z",
        0x5B => "LWin",
        0x5C => "RWin",
        0x60 => "Numpad0",
        0x61 => "Numpad1",
        0x62 => "Numpad2",
        0x63 => "Numpad3",
        0x64 => "Numpad4",
        0x65 => "Numpad5",
        0x66 => "Numpad6",
        0x67 => "Numpad7",
        0x68 => "Numpad8",
        0x69 => "Numpad9",
        0x6A => "Numpad*",
        0x6B => "Numpad+",
        0x6D => "Numpad-",
        0x6E => "Numpad.",
        0x6F => "Numpad/",
        0x90 => "NumLock",
        0x91 => "ScrollLock",
        0xA0 => "LShift",
        0xA1 => "RShift",
        0xA2 => "LCtrl",
        0xA3 => "RCtrl",
        0xA4 => "LAlt",
        0xA5 => "RAlt",
        0xBA => ";",
        0xBB => "=",
        0xBC => ",",
        0xBD => "-",
        0xBE => ".",
        0xBF => "/",
        0xC0 => "`",
        0xDB => "[",
        0xDC => "\\",
        0xDD => "]",
        0xDE => "'",
        0xE2 => "OEM102",
        _ => "",
    }
}

/// Hasil rekaman satu sesi.
#[derive(Debug, Clone, Default)]
pub struct InputTrace {
    /// Kejadian, sudah dalam urutan waktu.
    pub events: Vec<KeyEvent>,
    /// Durasi rekaman yang diminta, dalam milidetik.
    pub requested_ms: u64,
    /// Apakah sesi ini **terpandu** — pengguna diinstruksikan menekan semua
    /// tombol, bukan sekadar mengetik bebas.
    ///
    /// Ini bukan detail kosmetik. `KEY-004` (tombol mati) hanya bisa ditegakkan
    /// kalau memang ada instruksi untuk menekan seluruh alfabet; tanpa itu,
    /// "tombol tidak muncul" cuma berarti "tidak ditekan", dan melaporkannya
    /// sebagai kerusakan adalah positif palsu.
    pub guided: bool,
}

impl InputTrace {
    /// Jumlah kejadian keydown per tombol.
    fn down_counts(&self) -> Vec<(KeyCode, usize)> {
        let mut v: Vec<(KeyCode, usize)> = Vec::new();
        for e in &self.events {
            if e.up {
                continue;
            }
            let c = e.code();
            match v.iter_mut().find(|(k, _)| *k == c) {
                Some((_, n)) => *n += 1,
                None => v.push((c, 1)),
            }
        }
        v
    }
}

/// Ambang: berapa kali `keydown` berulang tanpa `keyup` sebelum dianggap
/// mustahil berasal dari jari.
///
/// Auto-repeat Windows mulai setelah ~500 ms ditahan, dan pada keyboard
/// sungguhan selalu didahului satu `keydown` + satu jeda panjang. Nilai 3
/// dipilih supaya satu repeat sah (yang tetap punya pola jeda panjang) tidak
/// ikut tertangkap, sementara phantom repeat — yang datang dalam hitungan
/// milidetik — pasti tertangkap.
pub const PHANTOM_MIN_REPEATS: usize = 3;

/// Jendela waktu maksimum untuk rangkaian repeat yang dianggap phantom.
///
/// Auto-repeat OS punya interval ≥ ~30 ms pada setelan tercepat, dan yang
/// realistis 100–500 ms. Rangkaian yang datang lebih rapat dari 25 ms per
/// kejadian tidak mungkin berasal dari auto-repeat.
pub const PHANTOM_MAX_WINDOW_US: u64 = 300_000;

/// Interval minimum antar `keydown` agar rangkaian dianggap auto-repeat sah,
/// bukan phantom. Di bawah ini, keyboard mengirim lebih cepat daripada
/// kemampuan OS melakukan repeat.
pub const REPEAT_MIN_INTERVAL_US: u64 = 25_000;

/// Konversi mikrodetik ke milidetik sebagai pecahan.
///
/// `as` dari `u64` ke `f64` memang bisa kehilangan presisi, jadi konversinya
/// dilakukan pada bilangan yang sudah dijamin kecil: mikrodetik dibagi 1000
/// dulu, dan bagian pecahannya hanya 0..999. Nilai terbesar yang dikonversi
/// adalah detik jam (maks ~10^5), jauh di bawah 2^52.
fn ms(us: u64) -> f64 {
    let whole = u32::try_from(us / 1000).unwrap_or(u32::MAX);
    let frac = (us % 1000) as u32;
    f64::from(whole) + f64::from(frac) / 1000.0
}

/// Layout minimum yang wajar untuk laptop: 26 huruf, spasi, Enter, Backspace.
///
/// Dipakai `KEY-004`. Kalau sebagian besar dari 29 tombol ini tidak pernah
/// muncul di sesi **terpandu** (pengguna memang diminta menekan semuanya),
/// yang paling mungkin adalah matriks keyboard putus, bukan kebiasaan mengetik.
/// Di sesi bebas daftar ini tidak dipakai sama sekali — tidak menekan tombol
/// bukan bukti tombolnya rusak.
pub const REQUIRED_KEYS: &[(u8, &str)] = &[
    (0x1E, "A"),
    (0x30, "B"),
    (0x2E, "C"),
    (0x20, "D"),
    (0x12, "E"),
    (0x21, "F"),
    (0x22, "G"),
    (0x23, "H"),
    (0x17, "I"),
    (0x24, "J"),
    (0x25, "K"),
    (0x26, "L"),
    (0x32, "M"),
    (0x31, "N"),
    (0x18, "O"),
    (0x19, "P"),
    (0x10, "Q"),
    (0x13, "R"),
    (0x1F, "S"),
    (0x14, "T"),
    (0x16, "U"),
    (0x2F, "V"),
    (0x11, "W"),
    (0x2D, "X"),
    (0x15, "Y"),
    (0x2C, "Z"),
    (0x39, "Space"),
    (0x1C, "Enter"),
    (0x0E, "Backspace"),
];

/// Jalankan aturan input.
#[must_use]
pub fn evaluate(trace: &InputTrace) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(check_phantom_repeat(trace));
    out.extend(check_dead_keys(trace));
    out
}

/// `KEY-001` — `keydown` berulang tanpa `keyup` di interval yang mustahil.
/// Rangkaian `keydown` berurutan untuk satu tombol tanpa `keyup` di antaranya.
struct Run {
    code: KeyCode,
    vkey: u16,
    times: Vec<u64>,
}

/// Pecah trace menjadi rangkaian keydown-per-tombol.
///
/// Dipisah dari pembuatan temuan supaya bisa diuji sendiri: kalau pemecahan
/// rangkaian salah, seluruh analisis phantom repeat ikut salah, dan kesalahan
/// semacam itu jauh lebih mudah dilihat pada bentuk datanya daripada pada
/// laporan akhirnya.
fn runs_of(trace: &InputTrace) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut current: Option<Run> = None;

    for e in &trace.events {
        let code = e.code();
        if e.up {
            if current.as_ref().is_some_and(|r| r.code == code) {
                if let Some(r) = current.take() {
                    runs.push(r);
                }
            }
            continue;
        }
        match &mut current {
            Some(r) if r.code == code => r.times.push(e.at_us),
            Some(r) => {
                runs.push(std::mem::replace(
                    r,
                    Run {
                        code,
                        vkey: e.vkey,
                        times: vec![e.at_us],
                    },
                ));
            }
            None => {
                current = Some(Run {
                    code,
                    vkey: e.vkey,
                    times: vec![e.at_us],
                });
            }
        }
    }
    if let Some(r) = current.take() {
        runs.push(r);
    }
    runs
}

fn check_phantom_repeat(trace: &InputTrace) -> Vec<Finding> {
    let mut findings = Vec::new();
    for run in runs_of(trace) {
        if run.times.len() < PHANTOM_MIN_REPEATS {
            continue;
        }
        let span = run.times[run.times.len() - 1] - run.times[0];
        if span > PHANTOM_MAX_WINDOW_US {
            continue;
        }
        // Interval rata-rata harus di bawah batas auto-repeat.
        let intervals = (run.times.len() - 1) as u64;
        let avg = span / intervals.max(1);
        if avg >= REPEAT_MIN_INTERVAL_US {
            continue;
        }
        let label = run.code.label(run.vkey);
        let text = format!(
            "Tombol {label} mengirim {} kali dalam {:.1} ms tanpa keyup (rata-rata {:.2} ms antar kejadian). \
             Auto-repeat Windows tidak pernah secepat ini, jadi sinyalnya berasal dari matriks keyboard, \
             bukan dari tombol yang ditahan.",
            run.times.len(),
            ms(span),
            ms(avg)
        );
        let f = Finding::builder("KEY-001", ModuleId::Input, Severity::Warn, text)
            .confidence(Confidence::Medium)
            .evidence(Evidence::new(
            SOURCE_TRACE,
            "phantom_key",
            label.clone(),
        ))
        .evidence(Evidence::new(
            SOURCE_TRACE,
            "phantom_repeats",
            run.times.len().to_string(),
        ))
        .evidence(Evidence::new(
            SOURCE_TRACE,
            "phantom_span_ms",
            format!("{:.1}", ms(span)),
        ))
        .evidence(Evidence::new(
            SOURCE_TRACE,
            "phantom_avg_interval_ms",
            format!("{:.2}", ms(avg)),
        ))
        .how_to_verify(
            "Buka Notepad dan tahan tombol ini selama ~1 detik. Auto-repeat yang sah akan muncul \
             dengan jeda awal yang terasa, lalu karakter berulang pelan. Kalau karakter yang sama \
             muncul beruntun saat tombol TIDAK ditahan, itu phantom repeat. Rekam ulang dengan \
             `cekbekas input --seconds 20` sambil mengetik kalimat biasa tanpa menahan tombol apa pun.",
        )
        .false_positive(
            "Beberapa utilitas makro/remapper (AutoHotkey, software gaming keyboard) memang \
             mengirim ulang keydown dengan jeda sangat rapat. Matikan software tersebut sebelum \
             merekam. Emulator/keyboard virtual juga bisa memicu pola ini tanpa ada kerusakan fisik.",
        )
        .build();
        if let Ok(f) = f {
            findings.push(f);
        }
    }
    findings
}

/// `KEY-004` — tombol yang tidak pernah terkirim selama sesi.
///
/// Ini sengaja `Notice` dengan keyakinan `Low`: tidak adanya kejadian bisa
/// berarti tombolnya rusak, bisa juga karena memang tidak ditekan. Tanpa daftar
/// tombol yang **seharusnya** ditekan, klaim yang jujur hanyalah "tidak
/// terlihat", bukan "mati".
fn check_dead_keys(trace: &InputTrace) -> Vec<Finding> {
    // Tanpa sesi terpandu, "tombol tidak muncul" berarti "tidak ditekan".
    // Melaporkannya sebagai tombol mati akan salah hampir setiap kali.
    if !trace.guided {
        return Vec::new();
    }
    let codes = trace.down_counts();
    if codes.is_empty() {
        return Vec::new();
    }

    let seen: Vec<u8> = codes.iter().map(|(c, _)| c.scan).collect();
    let missing: Vec<&str> = REQUIRED_KEYS
        .iter()
        .filter(|(scan, _)| !seen.contains(scan))
        .map(|(_, name)| *name)
        .collect();

    // Satu atau dua tombol yang tidak muncul dari 29 tombol wajib masih wajar
    // (sesi pendek, orang memang tidak mengetik Z). Yang layak disebut hanya
    // kalau jumlahnya besar, karena itu menandakan area matriks, bukan kebetulan.
    if missing.len() < REQUIRED_KEYS.len() / 2 {
        return Vec::new();
    }

    let shown = missing.join(", ");
    let text = format!(
        "{} dari {} tombol wajib tidak pernah terkirim selama rekaman {} detik: {}. \
         Ini terlalu banyak untuk dijelaskan oleh kebetulan pengetikan.",
        missing.len(),
        REQUIRED_KEYS.len(),
        trace.requested_ms / 1000,
        shown
    );

    let f = Finding::builder("KEY-004", ModuleId::Input, Severity::Notice, text)
        .confidence(Confidence::Low)
        .evidence(Evidence::new(
        SOURCE_TRACE,
        "missing_required_keys",
        missing.len().to_string(),
    ))
    .evidence(Evidence::new(
        SOURCE_TRACE,
        "required_keys_total",
        REQUIRED_KEYS.len().to_string(),
    ))
    .evidence(Evidence::new(SOURCE_TRACE, "missing_list", shown))
    .evidence(Evidence::new(
        SOURCE_TRACE,
        "distinct_keys_seen",
        codes.len().to_string(),
    ))
    .how_to_verify(
        "Buka keyboard tester online (mis. keyboardtester.com) di browser dan tekan tombol yang \
         dilaporkan tidak muncul. Kalau di sana juga tidak ada respons, tombolnya memang tidak \
         mengirim scancode. Bandingkan dengan keyboard USB eksternal: kalau di eksternal muncul, \
         masalahnya di keyboard internal.",
    )
    .false_positive(
        "Sesi rekaman yang terlalu pendek wajar melewatkan banyak tombol. Pastikan merekam minimal \
         30 detik sambil mengetik kalimat yang memakai seluruh alfabet. Layout non-QWERTY (AZERTY, \
         Dvorak) juga akan memetakan scancode ke huruf berbeda, jadi daftar wajib di sini tidak \
         berlaku.",
    )
    .build();

    f.map_or_else(|_| Vec::new(), |f| vec![f])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(scan: u8, up: bool, at_us: u64) -> KeyEvent {
        KeyEvent {
            scan,
            extended: false,
            up,
            at_us,
            vkey: 0,
        }
    }

    fn trace(events: Vec<KeyEvent>) -> InputTrace {
        InputTrace {
            events,
            requested_ms: 30_000,
            guided: false,
        }
    }

    /// Sesi terpandu: pengguna diminta menekan semua tombol. Hanya di sesi
    /// inilah klaim "tombol tidak terkirim" sah.
    fn guided(events: Vec<KeyEvent>) -> InputTrace {
        InputTrace {
            events,
            requested_ms: 60_000,
            guided: true,
        }
    }

    #[test]
    fn phantom_repeat_is_detected() {
        // Mesin referensi: tombol Y mengirim 6 keydown dalam 12 ms tanpa keyup.
        // Ini persis pola yang membuat pengguna melihat "yyyyy".
        let mut events = Vec::new();
        for i in 0..6 {
            events.push(ev(0x15, false, 1_000 + i * 2_000));
        }
        events.push(ev(0x15, true, 1_020_000));
        let f = evaluate(&trace(events));
        assert_eq!(f.len(), 1, "harus ada satu temuan");
        assert_eq!(f[0].id(), "KEY-001");
        assert_eq!(f[0].severity(), Severity::Warn);
    }

    #[test]
    fn legitimate_auto_repeat_is_not_flagged() {
        // Auto-repeat Windows: jeda awal ~500 ms, lalu repeat tiap ~33 ms.
        // Pola ini SAH dan tidak boleh dianggap kerusakan.
        let mut events = vec![ev(0x15, false, 0)];
        let mut t = 500_000;
        for _ in 0..8 {
            events.push(ev(0x15, false, t));
            t += 33_000;
        }
        events.push(ev(0x15, true, t));
        let f = evaluate(&trace(events));
        assert!(
            f.is_empty(),
            "auto-repeat sah tidak boleh jadi temuan: {f:?}"
        );
    }

    #[test]
    fn two_extra_down_events_are_below_threshold() {
        // Dua keydown beruntun masih bisa dijelaskan debounce buruk.
        let events = vec![
            ev(0x15, false, 0),
            ev(0x15, false, 5_000),
            ev(0x15, true, 90_000),
        ];
        assert_eq!(evaluate(&trace(events)).len(), 0);
    }

    #[test]
    fn repeat_spread_over_a_long_window_is_not_phantom() {
        let events = vec![
            ev(0x15, false, 0),
            ev(0x15, false, 1_000_000),
            ev(0x15, false, 2_000_000),
            ev(0x15, true, 2_100_000),
        ];
        assert_eq!(evaluate(&trace(events)).len(), 0);
    }

    #[test]
    fn keyboard_interleaving_does_not_hide_the_phantom() {
        // Huruf lain diketik di antara burst phantom.
        let events = vec![
            ev(0x15, false, 0),
            ev(0x15, false, 3_000),
            ev(0x15, false, 6_000),
            ev(0x30, false, 40_000),
            ev(0x30, true, 80_000),
            ev(0x15, true, 100_000),
        ];
        assert_eq!(evaluate(&trace(events)).len(), 1);
    }

    #[test]
    fn evidence_names_the_offending_key() {
        let mut events = Vec::new();
        for i in 0..3 {
            events.push(KeyEvent {
                scan: 0x15,
                extended: false,
                up: false,
                at_us: i * 2_000,
                vkey: 0x59,
            });
        }
        events.push(KeyEvent {
            scan: 0x15,
            extended: false,
            up: true,
            at_us: 60_000,
            vkey: 0x59,
        });
        let f = evaluate(&trace(events));
        let key_ev = f[0]
            .evidence()
            .iter()
            .find(|e| e.field == "phantom_key")
            .expect("harus menyebut tombolnya");
        assert!(
            key_ev.value.contains("15") && key_ev.value.contains('Y'),
            "label harus memuat scancode dan nama: {}",
            key_ev.value
        );
    }

    #[test]
    fn extended_and_plain_scancode_are_different_keys() {
        // Enter (1C) vs NumpadEnter (E0-1C): dua tombol fisik berbeda.
        let mut events = Vec::new();
        for i in 0..3 {
            events.push(ev(0x1C, false, i * 1_000));
        }
        events.push(KeyEvent {
            scan: 0x1C,
            extended: true,
            up: false,
            at_us: 5_000,
            vkey: 0,
        });
        // Burst 3 hanya untuk Enter biasa; NumpadEnter cuma sekali.
        let f = evaluate(&trace(events));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn empty_trace_produces_nothing() {
        assert_eq!(evaluate(&InputTrace::default()).len(), 0);
    }

    #[test]
    fn session_without_enough_keys_reports_missing_ones() {
        let events = vec![
            ev(0x1E, false, 0),
            ev(0x1E, true, 1_000),
            ev(0x30, false, 2_000),
            ev(0x30, true, 3_000),
            ev(0x2E, false, 4_000),
            ev(0x2E, true, 5_000),
        ];
        let f = evaluate(&guided(events));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id(), "KEY-004");
        // Ketidakhadiran bukan bukti: sengaja Notice + Low.
        assert_eq!(f[0].severity(), Severity::Notice);
        assert_eq!(f[0].confidence(), Confidence::Low);
    }

    #[test]
    fn full_keyboard_session_has_no_dead_key_claim() {
        let alphabet: [u8; 26] = [
            0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
            0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,
        ];
        let mut events = Vec::new();
        let mut t = 0;
        for s in alphabet.into_iter().chain([0x39, 0x1C, 0x0E]) {
            events.push(ev(s, false, t));
            events.push(ev(s, true, t + 40_000));
            t += 100_000;
        }
        let f = evaluate(&guided(events));
        assert!(
            f.iter().all(|x| x.id() != "KEY-004"),
            "sesi lengkap tidak boleh mengklaim tombol mati"
        );
    }

    #[test]
    fn unguided_session_never_claims_dead_keys() {
        // Sesi bebas 30 detik yang hanya mengetik "halo" tidak boleh
        // disimpulkan apa pun soal tombol yang tidak ditekan.
        let events = vec![
            ev(0x23, false, 0),
            ev(0x23, true, 40_000),
            ev(0x1E, false, 100_000),
            ev(0x1E, true, 140_000),
            ev(0x26, false, 200_000),
            ev(0x26, true, 240_000),
            ev(0x18, false, 300_000),
            ev(0x18, true, 340_000),
        ];
        let f = evaluate(&trace(events));
        assert!(
            f.iter().all(|x| x.id() != "KEY-004"),
            "sesi bebas tidak boleh mengklaim tombol mati"
        );
    }

    #[test]
    fn every_finding_has_verification_and_false_positive() {
        let mut events = Vec::new();
        for i in 0..5 {
            events.push(ev(0x15, false, 1_000 + i * 1_500));
        }
        for x in &evaluate(&trace(events)) {
            assert!(
                !x.how_to_verify().is_empty(),
                "{} tanpa how_to_verify",
                x.id()
            );
            assert!(
                !x.false_positive().is_empty(),
                "{} tanpa false_positive",
                x.id()
            );
        }
    }
}
