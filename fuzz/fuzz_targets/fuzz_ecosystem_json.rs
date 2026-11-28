//! Fuzz target: the ecosystem and store-table JSON readers (`UNX-SR-18`):
//! `nexus_detect::image_ecosystem::ImageEcosystem::from_json`,
//! `nexus_detect::image_stores::ImageStoreRegistry::from_json` and
//! `nexus_detect::task_roles::TaskRoleTable::from_json`. Role ids are validated
//! against the built-in vocabulary (`CWE-20`); traversal-shaped rows and
//! duplicates must be refused.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let vocab = nexus_detect::record::Vocabulary::builtin();
    let roles = vocab.roles();
    let bases: std::collections::BTreeSet<String> = vocab.lists().base_groups.into_iter().collect();
    let _ = nexus_detect::image_ecosystem::ImageEcosystem::from_json(text, &roles, &bases);
    let _ = nexus_detect::image_stores::ImageStoreRegistry::from_json(text, &roles);
    let _ = nexus_detect::task_roles::TaskRoleTable::from_json(text, &roles);
});
