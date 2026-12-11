//! Parser untuk rekaman Raw Input (`KEY-*`).
//!
//! Format sengaja **teks biasa**, bukan biner atau JSON: rekaman adalah bukti,
//! dan bukti yang tidak bisa dibaca manusia tanpa alat khusus bukan bukti yang
//! baik. Satu baris = satu kejadian, dipisah tab:
//!
//! ```text
//! # cekbekas/input-trace/v1
//! # duration_ms=20000
//! # guided=1
//! 1E -> down -> 1155271 -> 0041
//! 1E -> up   -> 1155318 -> 0041
//! E0-1C -> down -> 2030189 -> 004D
//! ```
//!
//! Kolom dipisah TAB: scancode (prefix `E0-` untuk extended), arah, timestamp
//! mikrodetik relatif awal rekaman, dan virtual-key dalam hex. Di atas dipakai
//! `->` hanya supaya pembaca manusia melihat batas kolom tanpa tab literal. Baris berawalan `#` adalah
//! komentar dan diabaikan, sehingga penulis rekaman boleh menambahkan metadata
//! tanpa merusak parser.

use crate::rules::input::{InputTrace, KeyEvent};

/// Parse satu rekaman. Baris yang tidak bisa dibaca dilewati, bukan membuat
/// seluruh rekaman gagal — lebih baik menganalisis 900 kejadian dari 1000
/// daripada tidak menganalisis apa pun.
#[must_use]
pub fn parse(text: &str) -> InputTrace {
    let mut ctx = ParseCtx::default();
    for line in text.lines() {
        ctx.feed(line);
    }
    // Diurutkan sekali di akhir, bukan setiap baris: rekaman bisa berisi ribuan
    // kejadian, dan mengurutkan ulang tiap baris membuatnya kuadratik.
    ctx.events.sort_by_key(|e| e.at_us);
    InputTrace {
        events: ctx.events,
        requested_ms: ctx.duration_ms,
        guided: ctx.guided,
    }
}

#[derive(Default)]
struct ParseCtx {
    events: Vec<KeyEvent>,
    duration_ms: u64,
    guided: bool,
}

impl ParseCtx {
    fn feed(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        if let Some(meta) = line.strip_prefix('#') {
            self.read_meta(meta.trim());
            return;
        }
        let mut parts = line.split('\t');
        let Some(code) = parts.next() else { return };
        let Some(dir) = parts.next() else { return };
        let Some(ts) = parts.next() else { return };

        let extended = code.starts_with("E0-");
        let hex = code.strip_prefix("E0-").unwrap_or(code);
        let Ok(scan) = u8::from_str_radix(hex, 16) else {
            return;
        };
        let up = match dir {
            "up" => true,
            "down" => false,
            _ => return,
        };
        let Ok(at_us) = ts.trim().parse::<u64>() else {
            return;
        };
        let vkey = parts.next().unwrap_or("0").trim();
        let vkey = vkey.strip_prefix("0x").unwrap_or(vkey);
        let vkey = u16::from_str_radix(vkey, 16).unwrap_or(0);

        self.events.push(KeyEvent {
            scan,
            extended,
            up,
            at_us,
            vkey,
        });
    }

    fn read_meta(&mut self, meta: &str) {
        // `duration_ms=20000` — ditulis probe supaya laporan bisa menyebut
        // durasi sesi yang sebenarnya, bukan menebak dari timestamp terakhir.
        if let Some(v) = meta.strip_prefix("duration_ms=") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                self.duration_ms = ms;
            }
        }
        if let Some(v) = meta.strip_prefix("guided=") {
            self.guided = v.trim() == "1" || v.trim().eq_ignore_ascii_case("true");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_trace() {
        let t = parse(
            "# cekbekas/input-trace/v1\n\
             # duration_ms=4000\n\
             1E\tdown\t1000\t0041\n\
             1E\tup\t1050\t0041\n",
        );
        assert_eq!(t.events.len(), 2);
        assert_eq!(t.requested_ms, 4000);
        assert_eq!(t.events[0].scan, 0x1E);
        assert!(!t.events[0].up);
        assert!(t.events[1].up);
        assert_eq!(t.events[0].vkey, 0x41);
    }

    #[test]
    fn extended_scancode_is_distinct_from_plain() {
        let t = parse("1C\tdown\t100\t000D\nE0-1C\tdown\t200\t0020\n");
        assert_eq!(t.events.len(), 2);
        assert!(!t.events[0].extended);
        assert!(t.events[1].extended);
        assert_ne!(t.events[0].code(), t.events[1].code());
    }

    #[test]
    fn garbage_lines_are_skipped_without_losing_the_rest() {
        let t = parse(
            "bukan scancode\tdown\t100\t0041\n\
             1E\tarah_ngawur\t200\t0041\n\
             1E\tdown\tabc\t0041\n\
             1E\tdown\t300\t0041\n",
        );
        assert_eq!(t.events.len(), 1, "hanya baris valid yang masuk");
        assert_eq!(t.events[0].at_us, 300);
    }

    #[test]
    fn events_are_sorted_by_time() {
        let t = parse("1E\tdown\t900\t0041\n1E\tup\t100\t0041\n");
        assert_eq!(t.events.len(), 2);
        assert!(t.events[0].at_us < t.events[1].at_us);
    }

    #[test]
    fn empty_input_is_an_empty_trace() {
        let t = parse("");
        assert_eq!(t.events.len(), 0);
        assert_eq!(t.requested_ms, 0);
    }
}
