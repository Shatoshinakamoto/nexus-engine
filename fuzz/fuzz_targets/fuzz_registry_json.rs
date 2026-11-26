//! Fuzz target: the registry JSON readers (`UNX-SR-18`):
//! `nexus_detect::registry::FormatRegistry::from_json` (shipped data) and
//! `nexus_detect::rules::RulePack::from_json` as `PackOrigin::User`
//! (untrusted user data). Wrong types, duplicate ids and oversized values
//! must all be refused.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = nexus_detect::registry::FormatRegistry::from_json(text);
    let _ = nexus_detect::rules::RulePack::from_json(text, nexus_detect::rules::PackOrigin::User);
});
