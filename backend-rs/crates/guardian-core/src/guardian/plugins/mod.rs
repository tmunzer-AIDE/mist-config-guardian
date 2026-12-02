//! `guardian/plugins/`: Guardian's deterministic rule plug-ins and the boundary they run behind.
//!
//! [`plugins`] is the attempt's fixed set, in id order. Their declared read allowances sum to within the attempt's
//! own rule-read budget, which [`base::rule_allowances`] checks and the Reader then charges per plug-in.

pub mod base;
pub mod dns;
pub mod switch_port;
mod wlan;
pub mod wlan_auth;
pub mod wlan_removal;

use base::RulePlugin;

/// `PLUGINS`: the attempt's fixed set, in id order.
pub fn plugins() -> [&'static dyn RulePlugin; 4] {
    [
        &dns::DnsPlugin,
        &switch_port::SwitchPortPlugin,
        &wlan_auth::WlanAuthPlugin,
        &wlan_removal::WlanRemovalPlugin,
    ]
}
