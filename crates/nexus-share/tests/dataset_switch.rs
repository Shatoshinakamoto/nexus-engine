//! File: crates/nexus-share/tests/dataset_switch.rs
//!
//! Purpose: `nexus_share::dataset::turn_on` (the option `--share-datasets` of `nexus-runtime serve`) allows the
//! `dataset` kind for the whole process, and without it the kind stays refused. The switch cannot be turned off again,
//! so this test has a file, and with it a process, of its own.
//!
//! Inputs: one made-up package folder in the temporary folder. Outputs: none. Trust boundary: none crossed.
//!
//! Security: checks deny by default (NIST CM-7, CWE-1188) and that turning the kind on does not skip the check of the
//! content (CWE-20).
//!
//! Dependencies: nexus-share only.

use nexus_share::dataset;
use nexus_share::kinds::{check_content, Kind};

#[test]
fn the_option_allows_datasets_and_nothing_else_changes() {
    std::env::remove_var(dataset::SWITCH_ENV);
    let dir = std::env::temp_dir().join(format!("nexus-dataset-switch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("rows.jsonl"), "{\"text\": \"hello\"}\n").unwrap();

    assert!(!dataset::enabled());
    assert_eq!(
        check_content(Kind::Dataset, &dir).unwrap_err(),
        "kind_not_enabled"
    );

    dataset::turn_on();
    assert!(dataset::enabled());
    // The content is still checked: a dataset without a README is refused.
    assert_eq!(
        check_content(Kind::Dataset, &dir).unwrap_err(),
        "no_datasheet"
    );
    std::fs::remove_dir_all(&dir).ok();
}
