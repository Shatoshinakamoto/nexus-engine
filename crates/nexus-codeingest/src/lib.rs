//! Code intelligence for NEXUS: language breakdown, licence detection, licence-tagged snippets, repository fetch with
//! guaranteed pruning, and a searchable database. See the module headers for the security notes.
//!
//! Security references in the modules: CWE-22, CWE-88, CWE-89, CWE-377, CWE-400, CWE-459, CWE-918, CWE-1333.

pub mod fetch;
pub mod ingest;
pub mod lang;
pub mod license;
pub mod store;
