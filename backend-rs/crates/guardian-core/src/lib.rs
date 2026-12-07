//! Pure building blocks shared by every part of the Rust backend.
//!
//! Nothing in this crate touches the network, the database or the clock, so every function can be checked against
//! values produced by the Python backend. The byte-level contracts these functions keep are listed in
//! `backend-rs/README.md` under "Compatibility contracts".

pub mod agent_schema;
pub mod ai_evidence;
pub mod audits;
pub mod canonical;
pub mod capture;
pub mod change_reach;
pub mod change_scope;
pub mod deployment;
pub mod diffing;
pub mod fingerprint;
pub mod git;
pub mod guardian;
pub mod outage_verdict;
pub mod policy;
pub mod pyjson;
pub mod registry;
pub mod relationships;
pub mod secrets;
pub mod vault;
pub mod webhook;
