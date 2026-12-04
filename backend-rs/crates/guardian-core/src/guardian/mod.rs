//! Guardian's pure investigation core (`guardian/`): the contracts, the change model, the evidence
//! budgets, the coverage ledger, deployment pairing and the outage phase.
//!
//! Nothing here touches the database or the network, so it is tested against Python's own results directly, except
//! the outage phase, which has no Python equivalent.

pub mod agent;
pub mod attempt;
pub mod change;
pub mod composition;
pub mod contracts;
pub mod deployment;
pub mod evidence;
pub mod impact_rules;
pub mod ledger;
pub mod mcp_allowlist;
pub mod moment;
pub mod outage;
pub mod payloads;
pub mod plugins;
pub mod reader;
pub mod reads;
pub mod report;
pub mod repository;
pub mod second_opinion;
pub mod trigger;
