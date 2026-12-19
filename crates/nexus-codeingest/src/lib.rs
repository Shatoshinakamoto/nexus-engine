//! Code intelligence for NEXUS: language breakdown, licence detection, licence-tagged snippets, repository fetch with
//! guaranteed pruning, and a searchable database. See the module headers for the security notes.

pub mod fetch;
pub mod ingest;
pub mod lang;
pub mod license;
pub mod store;
