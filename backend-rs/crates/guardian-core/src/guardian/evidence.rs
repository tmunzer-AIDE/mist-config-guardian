//! Guardian's evidence registry and aggregate byte budgets (`guardian/evidence.py`).
//!
//! Every E-id is assigned when its read is reserved and is never renumbered. The registry refuses evidence above its
//! source's budget, so what reaches a run or a prompt is bounded before persistence, not after.
//!
//! Each source degrades to a count-only digest that always fits: [`pack`] keeps items in priority order while they
//! fit and counts the rest per category, and [`bounded`] builds a view from that and re-measures it, dropping more
//! items until it fits. Budgets count serialized UTF-8 JSON bytes as Pydantic writes them, with KB = 1,000 bytes.

use super::contracts::{Evidence, MAX_MCP_CALLS, MAX_RULE_READS, Validate, check_pattern};
use crate::pyjson::pydantic_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

pub const KB: i64 = 1_000;

pub const SYSTEM_PROMPT_BUDGET: i64 = 3 * KB;
pub const TOOL_CATALOGUE_BUDGET: i64 = 8 * KB;
pub const CHANGE_VIEW_BUDGET: i64 = 6 * KB;
pub const DETERMINISTIC_VIEW_BUDGET: i64 = 6 * KB;
pub const MONITORING_EVIDENCE_BUDGET: i64 = 18 * KB;
pub const DEPLOYMENT_EVIDENCE_BUDGET: i64 = 4 * KB;
pub const FEEDBACK_BUDGET: i64 = KB;
pub const PROMPT_FIXED_BUDGET: i64 = 48 * KB;
pub const RULE_EVIDENCE_ITEM_BUDGET: i64 = 4 * KB;
pub const MCP_EVIDENCE_ITEM_BUDGET: i64 = 4 * KB;
pub const PROMPT_WITHHOLDABLE_BUDGET: i64 =
    MAX_RULE_READS * RULE_EVIDENCE_ITEM_BUDGET + MAX_MCP_CALLS * MCP_EVIDENCE_ITEM_BUDGET;
pub const PROMPT_CAP: i64 = 96 * KB;
pub const LEDGER_VIEW_BUDGET: i64 = 24 * KB;
pub const CONCLUSIONS_BUDGET: i64 = 8 * KB;
pub const IMPACTED_DEVICES_BUDGET: i64 = 12 * KB;
pub const MODEL_OUTPUT_BUDGET: i64 = 3 * KB;
pub const STEPS_BUDGET: i64 = 40 * KB;
pub const RUN_STORED_BUDGET: i64 = 180 * KB;
pub const RUN_ENVELOPE_BUDGET: i64 = 8 * KB;

/// An id no attempt can exceed. Sizing an item under it before its id is reserved gives an upper bound.
pub const WIDEST_EVIDENCE_ID: &str = "E999999";
/// The payload walk stops where redaction already replaced everything with a marker.
const MAX_PAYLOAD_DEPTH: usize = 12;
pub const MAC_DIGITS: usize = 12;

/// Omitted items per category, in key order.
pub type Counts = BTreeMap<String, i64>;

/// `json_size`: serialized UTF-8 JSON bytes, as every budget counts them.
pub fn json_size<T: Serialize + ?Sized>(value: &T) -> i64 {
    let value = serde_json::to_value(value).expect("a contract serializes to JSON");
    pydantic_json(&value).len() as i64
}

/// Even a count-only digest does not fit: its categories are not a small closed set. A programming error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct BudgetError(pub String);

/// Evidence was recorded without its reservation, twice, invalid, or above its source's budget.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct EvidenceError(pub String);

/// `Packed`: items kept in priority order, and how many of each category were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed<T> {
    pub kept: Vec<T>,
    pub omitted: Counts,
}

/// `_counts`: the nonzero counts.
fn nonzero(omitted: &Counts) -> Counts {
    omitted
        .iter()
        .filter(|(_, count)| **count != 0)
        .map(|(name, count)| (name.clone(), *count))
        .collect()
}

/// `pack`: keep items in priority order while they fit, and count the rest per category.
///
/// `priority` must order items totally, so the result does not depend on input order. `overhead(omitted, kept)`
/// returns every byte besides the kept items themselves. An item too large for the space left is counted and packing
/// continues with the next one.
pub fn pack<T, K: Ord>(
    items: Vec<T>,
    budget: i64,
    priority: impl Fn(&T) -> K,
    category: impl Fn(&T) -> String,
    overhead: impl Fn(&Counts, usize) -> i64,
    size: impl Fn(&T) -> i64,
) -> Result<Packed<T>, BudgetError> {
    let mut ordered = items;
    ordered.sort_by_key(|item| priority(item));
    let mut omitted = Counts::new();
    for item in &ordered {
        *omitted.entry(category(item)).or_default() += 1;
    }
    if overhead(&omitted, 0) > budget {
        return Err(BudgetError(format!(
            "A count-only digest of {} items does not fit {budget} bytes",
            omitted.values().sum::<i64>()
        )));
    }
    let mut kept = Vec::new();
    let mut used = 0;
    for item in ordered {
        let name = category(&item);
        *omitted.entry(name.clone()).or_default() -= 1;
        let item_size = size(&item);
        if used + item_size + overhead(&omitted, kept.len() + 1) <= budget {
            kept.push(item);
            used += item_size;
        } else {
            *omitted.entry(name).or_default() += 1;
        }
    }
    Ok(Packed {
        kept,
        omitted: nonzero(&omitted),
    })
}

/// `Bounded`: a list kept within a byte budget, items in priority order and a count per category of those left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounded<T> {
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
    #[serde(default)]
    pub omitted: Counts,
}

impl<T> Default for Bounded<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            omitted: Counts::new(),
        }
    }
}

impl<T> Bounded<T> {
    pub fn new(items: &[T], omitted: &Counts) -> Self
    where
        T: Clone,
    {
        Self {
            items: items.to_vec(),
            omitted: omitted.clone(),
        }
    }

    pub fn omitted_count(&self) -> i64 {
        self.omitted.values().sum()
    }
}

/// `bounded`: build a view within `budget` from the items [`pack`] keeps; it degrades, it never fails on size.
///
/// `build(items, omitted)` embeds the kept items and their omitted counts. The built view is measured, and while it
/// is still too large the lowest-priority kept item moves into the counts.
pub fn bounded<T: Serialize, K: Ord, V: Serialize>(
    items: Vec<T>,
    budget: i64,
    priority: impl Fn(&T) -> K,
    category: impl Fn(&T) -> String,
    build: impl Fn(&[T], &Counts) -> V,
) -> Result<V, BudgetError> {
    let mut ordered = items;
    ordered.sort_by_key(|item| priority(item));
    let mut everything = Counts::new();
    for item in &ordered {
        *everything.entry(category(item)).or_default() += 1;
    }
    let digest_only = json_size(&build(&[], &everything));
    let whole_wrapper = json_size(&build(&[], &Counts::new())) - json_size(&Counts::new());
    let digest_wrapper = digest_only - json_size(&everything);
    let overhead = |omitted: &Counts, kept: usize| {
        let counts = nonzero(omitted);
        let wrapper = if counts.is_empty() {
            whole_wrapper
        } else {
            digest_wrapper
        };
        wrapper + json_size(&counts) + (kept as i64 - 1).max(0)
    };
    let packed = pack(ordered, budget, &priority, &category, overhead, |item| {
        json_size(item)
    })?;
    let mut kept = packed.kept;
    let mut omitted = packed.omitted;
    let mut view = build(&kept, &omitted);
    while !kept.is_empty() && json_size(&view) > budget {
        let dropped = kept.pop().expect("a kept item");
        *omitted.entry(category(&dropped)).or_default() += 1;
        view = build(&kept, &omitted);
    }
    Ok(view)
}

/// `_source_family`: `monitoring`, `deployment`, `rule` or `mcp`, the budget an evidence source draws on.
fn source_family(source: &str) -> &str {
    source.split(':').next().unwrap_or(source)
}

fn item_budget(family: &str) -> Option<i64> {
    match family {
        "deployment" => Some(DEPLOYMENT_EVIDENCE_BUDGET),
        "rule" => Some(RULE_EVIDENCE_ITEM_BUDGET),
        "mcp" => Some(MCP_EVIDENCE_ITEM_BUDGET),
        _ => None,
    }
}

fn source_budget(family: &str) -> i64 {
    match family {
        "monitoring" => MONITORING_EVIDENCE_BUDGET,
        "deployment" => DEPLOYMENT_EVIDENCE_BUDGET,
        "rule" => MAX_RULE_READS * RULE_EVIDENCE_ITEM_BUDGET,
        _ => MAX_MCP_CALLS * MCP_EVIDENCE_ITEM_BUDGET,
    }
}

/// `EvidenceRegistry`: one attempt's evidence, E-ids assigned at reservation, in order, and never renumbered.
///
/// A reservation that is never recorded, such as a read cut off by the deadline, leaves a gap in the numbering
/// rather than a renumbering.
#[derive(Debug, Clone, Default)]
pub struct EvidenceRegistry {
    reserved: Vec<String>,
    recorded: HashMap<String, Evidence>,
    bytes: HashMap<String, i64>,
}

impl EvidenceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// `reserve`: assign the next E-id to a read from `source` before the read starts.
    pub fn reserve(&mut self, source: &str) -> Result<String, EvidenceError> {
        check_pattern("evidence source", source).map_err(|e| EvidenceError(e.0))?;
        self.reserved.push(source.to_string());
        Ok(format!("E{}", self.reserved.len()))
    }

    fn reserved_source(&self, evidence_id: &str) -> Option<&str> {
        let number: usize = evidence_id.strip_prefix('E')?.parse().ok()?;
        if evidence_id != format!("E{number}") {
            return None;
        }
        self.reserved
            .get(number.checked_sub(1)?)
            .map(String::as_str)
    }

    /// `record`: store evidence under its reserved id, within the item and aggregate budgets of its source.
    pub fn record(&mut self, evidence: Evidence) -> Result<Evidence, EvidenceError> {
        evidence.validate().map_err(|e| EvidenceError(e.0))?;
        if self.reserved_source(&evidence.id) != Some(evidence.source.as_str()) {
            return Err(EvidenceError(format!(
                "{} was not reserved for {}",
                evidence.id, evidence.source
            )));
        }
        if self.recorded.contains_key(&evidence.id) {
            return Err(EvidenceError(format!(
                "{} is already recorded",
                evidence.id
            )));
        }
        let family = source_family(&evidence.source).to_string();
        let size = json_size(&evidence);
        if let Some(budget) = item_budget(&family)
            && size > budget
        {
            return Err(EvidenceError(format!(
                "{} is {size} bytes, above the {budget}-byte {family} item budget",
                evidence.id
            )));
        }
        let used = self.bytes.get(&family).copied().unwrap_or(0);
        let budget = source_budget(&family);
        if used + size > budget {
            return Err(EvidenceError(format!(
                "{} would take {family} evidence above its {budget}-byte budget",
                evidence.id
            )));
        }
        self.bytes.insert(family, used + size);
        self.recorded.insert(evidence.id.clone(), evidence.clone());
        Ok(evidence)
    }

    pub fn get(&self, evidence_id: &str) -> Option<&Evidence> {
        self.recorded.get(evidence_id)
    }

    /// Recorded evidence in E-id order, as a run stores it.
    pub fn evidence(&self) -> Vec<Evidence> {
        let mut items: Vec<Evidence> = self.recorded.values().cloned().collect();
        items.sort_by_key(|item| item.id[1..].parse::<u64>().unwrap_or(u64::MAX));
        items
    }
}

/// `normalized_mac`: a device identity as Guardian stores it, or `None` when the value is not one.
pub fn normalized_mac(value: &Value) -> Option<String> {
    let Value::String(text) = value else {
        return None;
    };
    normalized_mac_str(text)
}

/// [`normalized_mac`] for text.
pub fn normalized_mac_str(text: &str) -> Option<String> {
    let stripped: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect::<String>()
        .to_lowercase();
    // Lowercased first, so every hex digit left is a lowercase one.
    (stripped.len() == MAC_DIGITS && stripped.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(stripped)
}

/// `mentions_device`: whether one evidence item names a device, in its scope, in its rows, or in its digest
/// identities. It is not a claim that the device is impacted, only that this item is about it.
pub fn mentions_device(evidence: &Evidence, mac: &str) -> bool {
    evidence.scope.device_macs.iter().any(|m| m == mac)
        || evidence.payload.values().any(|item| names(item, mac, 1))
}

fn names(value: &Value, mac: &str, depth: usize) -> bool {
    if depth > MAX_PAYLOAD_DEPTH {
        return false;
    }
    match value {
        Value::String(_) => normalized_mac(value).as_deref() == Some(mac),
        Value::Object(map) => map.values().any(|item| names(item, mac, depth + 1)),
        Value::Array(items) => items.iter().any(|item| names(item, mac, depth + 1)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macs_are_normalized_whatever_their_separators() {
        assert_eq!(
            normalized_mac_str("AA:bb-CC.dd:ee:FF").as_deref(),
            Some("aabbccddeeff")
        );
        assert_eq!(normalized_mac_str("aabbccddeef"), None);
        assert_eq!(normalized_mac_str("aabbccddeefg"), None);
    }

    #[test]
    fn packing_counts_what_does_not_fit() {
        let items: Vec<i64> = (1..=10).collect();
        let packed = pack(
            items,
            10,
            |i| -*i,
            |i| if i % 2 == 0 { "even" } else { "odd" }.to_string(),
            |_, _| 0,
            |i| *i,
        )
        .unwrap();
        // 10 fits alone; 9..2 are too large for what is left, 0 bytes remain.
        assert_eq!(packed.kept, vec![10]);
        assert_eq!(packed.omitted.get("odd"), Some(&5));
        assert_eq!(packed.omitted.get("even"), Some(&4));
    }
}
