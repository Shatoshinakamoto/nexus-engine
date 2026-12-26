// =============================================================================
// File: crates/nexus-sheet/src/lib.rs
// Purpose: crate root of `nexus-sheet`, plain-text `.nxs` sheets with typed columns, units, exact arithmetic and
//          uncertainty (plan docs/roadmap/OMASHEET-CONCEPTS-PLAN.md row OMS-E1; format
//          docs/files/nxs-sheet-format.md; feature page docs/features/nxs-sheets.md). Concepts studied from
//          omasheet (MIT); no code copied.
// Inputs / trust boundaries: sheet files and formulas are UNTRUSTED text.
// Security controls: closed formula language parsed by our own parser (CWE-94/95: nothing is executed), size /
//          depth / big-number caps (CWE-20, CWE-400, CWE-674), Markdown output escaped (CWE-116).
// Dependencies: num-bigint, num-rational, num-traits, num-integer (exact numbers), serde_json (JSON output); all in the
//          workspace lock already.
// =============================================================================

//! Plain-text sheets: what Markdown tables are to prose, `.nxs` is to measured numbers.

pub mod edit;
pub mod expr;
pub mod inspect;
pub mod quantity;
pub mod render;
pub mod sheet;
pub mod units;
pub mod value;

/// The exact number type of [`units::Unit::factor`] and [`quantity::amount`], and its conversion to `f64`.
pub use num_rational::BigRational;
pub use num_traits::ToPrimitive;
pub use sheet::{print, Book, Diag, Style};
