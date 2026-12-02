//! Guardian's pure investigation core (`guardian/`): the contracts, the change model, the evidence
//! budgets, the coverage ledger and deployment pairing.
//!
//! Nothing here touches the database or the network, so it is tested against Python's own results directly.

pub mod change;
pub mod contracts;
pub mod deployment;
pub mod evidence;
pub mod ledger;
pub mod moment;
