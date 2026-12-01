//! Guardian's pure investigation core (`guardian/`): the contracts, the change model and the evidence budgets.
//!
//! Nothing here touches the database or the network, so it is tested against Python's own results directly.

pub mod change;
pub mod contracts;
pub mod evidence;
pub mod moment;
