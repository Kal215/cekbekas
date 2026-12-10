//! `cekbekas-core` — mesin aturan dan parser, tanpa I/O framework.
//!
//! Semua logika temuan adalah fungsi murni, sehingga bisa diuji di CI Linux
//! tanpa Windows dan tanpa hardware. Pembacaan data dari mesin (WMI, `powercfg`,
//! Raw Input) ada di crate CLI; crate ini hanya tahu cara membaca **byte dan teks**.

pub mod correlate;
pub mod model;
pub mod rules;
pub mod sources;

pub use model::{
    Confidence, Evidence, Finding, FindingBuilder, FindingError, ModuleId, ModuleReport,
    ModuleStatus, Severity, Tally,
};
