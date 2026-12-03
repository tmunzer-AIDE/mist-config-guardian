//! Values written by the Python backend itself (`tools/gen_golden.py`), checked byte for byte.

use base64::Engine as _;
use guardian_core::canonical::{
    HashKey, canonical_json, canonical_json_bson, legacy_configuration_hash,
};
use guardian_core::registry::get_definition;
use guardian_core::secrets::{protected_paths, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_core::webhook::{SignatureVersion, payload_hash, serialize_event, verify_signature};
use serde_json::Value;

const TEST_KEY: &str = "golden-test-key-not-a-secret";

fn rows(name: &str) -> Vec<Value> {
    // GUARDIAN_GOLDEN_DIR points at another copy of the data; the committed one was recorded from the Python backend.
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/tests/data", env!("CARGO_MANIFEST_DIR")));
    let path = format!("{dir}/{name}");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn configuration_hashes_match_python() {
    let key = HashKey::derive(TEST_KEY);
    let rows = rows("hash.jsonl");
    assert!(rows.len() >= 3000);
    for (i, row) in rows.iter().enumerate() {
        let ignored = strings(&row["ignored"]);
        let config = row["config"].as_object().unwrap();
        let canonical = canonical_json(config, &ignored);
        assert_eq!(
            key.hash(&canonical),
            row["v2"].as_str().unwrap(),
            "row {i}: {canonical}"
        );
        assert_eq!(
            legacy_configuration_hash(&canonical),
            row["legacy"].as_str().unwrap(),
            "row {i}"
        );
        assert!(key.matches(row["v2"].as_str().unwrap(), &canonical));
        assert!(key.matches(row["legacy"].as_str().unwrap(), &canonical));
        // The same configuration read back from MongoDB hashes the same.
        let stored = bson::to_document(&row["config"]).unwrap();
        assert_eq!(
            canonical_json_bson(&stored, &ignored).unwrap(),
            canonical,
            "row {i} as BSON"
        );
    }
}

#[test]
fn vault_reads_python_ciphertext() {
    let vault = Vault::new(TEST_KEY);
    for (i, row) in rows("vault.jsonl").iter().enumerate() {
        let plain = row["plain"].as_str().unwrap();
        let ctx = row["ctx"].as_str().unwrap();
        assert_eq!(
            vault
                .decrypt_for_context(row["enc"].as_str().unwrap(), ctx)
                .unwrap(),
            plain,
            "row {i}"
        );
        assert_eq!(
            vault.fingerprint(plain),
            row["fingerprint"].as_str().unwrap(),
            "row {i}"
        );
    }
}

#[test]
fn protected_configurations_reveal_and_hash_like_python() {
    let key = HashKey::derive(TEST_KEY);
    let vault = Vault::new(TEST_KEY);
    let mut with_secrets = 0;
    for (i, row) in rows("protect.jsonl").iter().enumerate() {
        let definition = get_definition(
            row["scope"].as_str().unwrap(),
            row["object_type"].as_str().unwrap(),
        )
        .unwrap();
        let protected = bson::to_document(&row["protected"]).unwrap();
        let plain = bson::to_document(&row["plain"]).unwrap();
        if !protected_paths(&protected).is_empty() {
            with_secrets += 1;
        }
        let revealed = reveal_configuration(&protected, &vault).unwrap();
        assert_eq!(revealed, plain, "row {i}");
        let canonical = canonical_json_bson(&revealed, &definition.ignored_fields).unwrap();
        assert_eq!(key.hash(&canonical), row["v2"].as_str().unwrap(), "row {i}");
        // What Rust protects, Python's layout reads back the same way.
        let again = guardian_core::secrets::protect_configuration(
            &plain,
            &vault,
            &definition.sensitive_fields,
        );
        let python_paths: Vec<String> = protected_paths(&protected)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let rust_paths: Vec<String> = protected_paths(&again)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(rust_paths, python_paths, "row {i}");
    }
    assert!(
        with_secrets > 300,
        "most rows carry at least one protected value ({with_secrets})"
    );
}

#[test]
fn webhook_payload_hashes_match_python() {
    for (i, row) in rows("payload.jsonl").iter().enumerate() {
        let event: Value = serde_json::from_str(row["body"].as_str().unwrap()).unwrap();
        let serialized = serialize_event(&event);
        assert_eq!(serialized, row["serialized"].as_str().unwrap(), "row {i}");
        assert_eq!(
            payload_hash(&serialized),
            row["hash"].as_str().unwrap(),
            "row {i}"
        );
    }
}

#[test]
fn webhook_signatures_match_python() {
    for (i, row) in rows("signature.jsonl").iter().enumerate() {
        let body = base64::engine::general_purpose::STANDARD
            .decode(row["body_b64"].as_str().unwrap())
            .unwrap();
        let secret = row["secret"].as_str().unwrap();
        assert!(
            verify_signature(
                &body,
                row["v1"].as_str().unwrap(),
                secret,
                SignatureVersion::V1
            ),
            "row {i}"
        );
        assert!(
            verify_signature(
                &body,
                &format!(" {} ", row["v2"].as_str().unwrap().to_uppercase()),
                secret,
                SignatureVersion::V2
            ),
            "row {i}"
        );
        assert!(
            !verify_signature(
                &body,
                row["v1"].as_str().unwrap(),
                secret,
                SignatureVersion::V2
            ),
            "row {i}"
        );
    }
}

fn object(text: &str) -> serde_json::Map<String, Value> {
    match serde_json::from_str(text).unwrap() {
        Value::Object(map) => map,
        _ => panic!("not an object"),
    }
}

#[test]
fn audit_targets_and_filter_match_python() {
    use guardian_core::audits::{is_configuration_change, resolve_audit_target};
    let rows = rows("audits.jsonl");
    assert!(rows.len() >= 3000);
    for row in rows {
        let event = object(row["event"].as_str().unwrap());
        let got = resolve_audit_target(&event).map(|t| {
            serde_json::json!({
                "key": t.definition.key, "scope": t.definition.scope.as_str(), "object_id": t.object_id,
                "site_id": t.site_id, "deleted": t.deleted, "object_name": t.object_name,
                "definitions": t.definitions().iter().map(|d| d.key.clone()).collect::<Vec<_>>(),
            })
        });
        assert_eq!(
            got.unwrap_or(Value::Null),
            row["target"],
            "{}",
            row["event"]
        );
        assert_eq!(
            Value::Bool(is_configuration_change(&event)),
            row["configuration_change"],
            "{}",
            row["event"]
        );
    }
}

#[test]
fn deployment_signals_match_python() {
    use guardian_core::deployment::normalize_deployment;
    let rows = rows("deployment.jsonl");
    assert!(rows.len() >= 2000);
    for row in rows {
        let event = object(row["event"].as_str().unwrap());
        let got = normalize_deployment(row["topic"].as_str().unwrap(), &event).map(|s| {
            serde_json::json!({
                "event_type": s.event_type, "outcome": s.outcome, "device_type": s.device_type,
                "device_mac": s.device_mac, "site_id": s.site_id.map(|u| u.hyphenated().to_string()),
                "occurred_at_ms": s.occurred_at_ms, "gaps": s.gaps,
            })
        });
        assert_eq!(
            got.unwrap_or(Value::Null),
            row["signal"],
            "{}",
            row["event"]
        );
    }
}

/// A configuration written as JSON text, in its own key order.
fn configuration(value: &Value) -> bson::Document {
    let parsed: Value = serde_json::from_str(value.as_str().unwrap()).unwrap();
    guardian_core::capture::json_to_bson(parsed.as_object().unwrap()).unwrap()
}

#[test]
fn configuration_diffs_match_python() {
    use guardian_core::capture::bson_to_json;
    use guardian_core::diffing::{
        build_json_patch, count_document_lines, diff_configurations, redact_document,
    };
    let rows = rows("diff.jsonl");
    assert!(rows.len() > 1000);
    for (i, row) in rows.iter().enumerate() {
        let before = configuration(&row["before"]);
        let after = configuration(&row["after"]);
        let sections = row["sections"]
            .as_array()
            .map(|_| strings(&row["sections"]));
        let diff = diff_configurations(
            &before,
            &after,
            row["include_entries"].as_bool().unwrap(),
            sections.as_deref(),
            usize::try_from(row["max_entries"].as_u64().unwrap()).unwrap(),
        );
        assert_eq!(
            serde_json::to_value(&diff).unwrap(),
            row["diff"],
            "row {i}: diff"
        );
        assert_eq!(
            Value::Array(build_json_patch(&before, &after)),
            row["patch"],
            "row {i}: patch"
        );
        assert_eq!(
            count_document_lines(&[&before, &after]) as u64,
            row["lines"].as_u64().unwrap(),
            "row {i}: lines"
        );
        assert_eq!(
            Value::Object(bson_to_json(&redact_document(&after))),
            row["redacted"],
            "row {i}: redacted"
        );
    }
}

#[test]
fn agent_actions_validate_like_python() {
    use guardian_core::agent_schema::{
        ACTION_SCHEMA, ACTION_SCHEMA_VERSION, action_error, capability_fingerprint, probe_request,
        validates_as_action,
    };
    let rows = rows("agent_schema.jsonl");
    let (mut checked, mut located) = (0, 0);
    for row in &rows {
        if let Some(schema) = row.get("schema") {
            assert_eq!(schema, ACTION_SCHEMA);
            assert_eq!(row["version"], ACTION_SCHEMA_VERSION);
            assert_eq!(row["probe_request"], probe_request().as_str());
            for case in row["fingerprints"].as_array().unwrap() {
                let [url, model, expected] = [0, 1, 2].map(|i| case[i].as_str().unwrap());
                assert_eq!(
                    capability_fingerprint(url, model, ACTION_SCHEMA_VERSION),
                    expected
                );
            }
            continue;
        }
        let content = row["content"].as_str().unwrap();
        assert_eq!(
            validates_as_action(content),
            row["valid"].as_bool().unwrap(),
            "{content}"
        );
        if let Some(expected) = row.get("error") {
            let parsed: Value = serde_json::from_str(content).unwrap();
            assert_eq!(
                action_error(&parsed).as_deref(),
                expected.as_str(),
                "{content}"
            );
            located += usize::from(
                expected
                    .as_str()
                    .is_some_and(|e| !e.ends_with("answer itself.")),
            );
        }
        checked += 1;
    }
    assert!(checked >= 1000 && located >= 300, "{checked} {located}");
}

/// One attempt to build a prompt, as the golden row records it: the text, or the refusal.
fn attempted(result: Result<String, guardian_core::ai_evidence::EvidenceError>) -> Value {
    match result {
        Ok(text) => serde_json::json!({ "text": text }),
        Err(error) => serde_json::json!({ "error": error.to_string() }),
    }
}

#[test]
fn ai_evidence_matches_python() {
    use guardian_core::ai_evidence::{
        FOLLOWUP_SYSTEM_PROMPT, MAX_EVIDENCE_ENTRIES, SUMMARY_SYSTEM_PROMPT, evidence_json,
        followup_prompt, summary_prompt,
    };
    use guardian_core::diffing::diff_configurations;
    let rows = rows("ai_evidence.jsonl");
    assert!(rows.len() > 500);
    assert_eq!(rows[0]["summary_system"], SUMMARY_SYSTEM_PROMPT);
    assert_eq!(rows[0]["followup_system"], FOLLOWUP_SYSTEM_PROMPT);
    let (mut refused, mut cut, mut followups) = (0, 0, 0);
    for (i, row) in rows.iter().enumerate().skip(1) {
        let sections = row["sections"]
            .as_array()
            .map(|_| strings(&row["sections"]));
        let diff = diff_configurations(
            &configuration(&row["before"]),
            &configuration(&row["after"]),
            row["include_entries"].as_bool().unwrap(),
            sections.as_deref(),
            usize::try_from(row["max_entries"].as_u64().unwrap()).unwrap(),
        );
        let limit = usize::try_from(row["limit"].as_u64().unwrap()).unwrap();
        let evidence = attempted(evidence_json(&diff, limit));
        assert_eq!(evidence, row["evidence"], "row {i}: evidence");
        refused += usize::from(evidence.get("error").is_some());
        cut += usize::from(diff.counts.changed > limit as i64);
        let summary = attempted(summary_prompt(&diff));
        if limit == MAX_EVIDENCE_ENTRIES {
            assert_eq!(summary, evidence, "row {i}: summary");
        } else {
            assert_eq!(summary, row["summary"], "row {i}: summary");
        }
        if let Some(expected) = row.get("followup") {
            let question = row["question"].as_str().unwrap();
            assert_eq!(
                attempted(followup_prompt(&diff, question)),
                *expected,
                "row {i}: followup"
            );
            followups += 1;
        }
    }
    assert!(
        refused > 0 && cut > 50 && followups > 10,
        "{refused} {cut} {followups}"
    );
}

#[test]
fn ai_summaries_parse_like_python() {
    use guardian_core::ai_evidence::parse_summary;
    let rows = rows("ai_summary.jsonl");
    assert!(rows.len() > 1000);
    for (i, row) in rows.iter().enumerate() {
        let (summary, cards) = parse_summary(row["content"].as_str().unwrap());
        assert_eq!(summary, row["summary"], "row {i}: summary");
        assert_eq!(
            serde_json::to_value(&cards).unwrap(),
            row["cards"],
            "row {i}: cards"
        );
    }
}

/// A Guardian contract read and validated, written as Pydantic writes it; `None` where Python refused it.
fn guardian_contract<T>(input: &str) -> Option<String>
where
    T: serde::de::DeserializeOwned
        + serde::Serialize
        + guardian_core::guardian::contracts::Validate,
{
    let value: T = serde_json::from_str(input).ok()?;
    value.validate().ok()?;
    Some(guardian_core::pyjson::pydantic_json(
        &serde_json::to_value(&value).unwrap(),
    ))
}

#[test]
fn guardian_contracts_validate_like_python() {
    use guardian_core::guardian::contracts::*;
    let rows = rows("guardian_contracts.jsonl");
    assert!(rows.len() >= 3600);
    for row in rows {
        let input = row["input"].as_str().unwrap();
        let read = match row["model"].as_str().unwrap() {
            "bound_reason" => Some(bound_reason(input)),
            "Target" => guardian_contract::<Target>(input),
            "ExpectedDevice" => guardian_contract::<ExpectedDevice>(input),
            "Obligation" => guardian_contract::<Obligation>(input),
            "Exclusion" => guardian_contract::<Exclusion>(input),
            "ObligationStatus" => guardian_contract::<ObligationStatus>(input),
            "RulePlan" => guardian_contract::<RulePlan>(input),
            "Evidence" => guardian_contract::<Evidence>(input),
            "Finding" => guardian_contract::<Finding>(input),
            "DeviceImpact" => guardian_contract::<DeviceImpact>(input),
            "Conclusion" => guardian_contract::<Conclusion>(input),
            "AgentConclusion" => guardian_contract::<AgentConclusion>(input),
            "LedgerRow" => guardian_contract::<LedgerRow>(input),
            "ChangeAtom" => guardian_contract::<ChangeAtom>(input),
            "RunAnchor" => guardian_contract::<RunAnchor>(input),
            "RunBudget" => guardian_contract::<RunBudget>(input),
            "CompactImpactedDevice" => guardian_contract::<CompactImpactedDevice>(input),
            "Gap" => guardian_contract::<Gap>(input),
            "Verdict" => guardian_contract::<Verdict>(input),
            other => panic!("unknown contract {other}"),
        };
        assert_eq!(read.as_deref(), row["output"].as_str(), "{row}");
    }
}

#[test]
fn guardian_change_sets_match_python() {
    use guardian_core::guardian::change::{ObjectChange, Scope, build_change_set, change_view};
    use guardian_core::pyjson::pydantic_json;
    let rows = rows("guardian_change.jsonl");
    assert!(rows.len() >= 450);
    let text = |v: &Value| v.as_str().map(str::to_string);
    let (mut built, mut viewed, mut truncated) = (0, 0, 0);
    for row in rows {
        let changes = row["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| ObjectChange {
                logical_object_id: text(&item["logical_object_id"]).unwrap(),
                scope: if item["scope"] == "site" {
                    Scope::Site
                } else {
                    Scope::Org
                },
                object_type: text(&item["object_type"]).unwrap(),
                name: text(&item["name"]).unwrap(),
                version: item["version"].as_i64().unwrap(),
                before: configuration(&item["before"]),
                after: configuration(&item["after"]),
                site_id: text(&item["site_id"]),
                device_mac: text(&item["device_mac"]),
                mist_id: text(&item["mist_id"]),
            })
            .collect();
        let set = build_change_set(changes).ok();
        let written = set
            .as_ref()
            .map(|set| pydantic_json(&serde_json::to_value(set).unwrap()));
        assert_eq!(written.as_deref(), row["set"].as_str(), "{row}");
        let Some(set) = set else { continue };
        built += 1;
        truncated += usize::from(set.atoms.iter().any(|atom| !atom.paths_complete));
        let budget = row["budget"].as_i64().unwrap();
        let view = change_view(&set, budget)
            .ok()
            .map(|view| pydantic_json(&serde_json::to_value(&view).unwrap()));
        assert_eq!(view.as_deref(), row["view"].as_str(), "{row}");
        if let Some(view) = view {
            assert!(view.len() as i64 <= budget);
            viewed += 1;
        }
    }
    assert!(
        built > 300 && viewed > 250 && truncated >= 2,
        "{built} {viewed} {truncated}"
    );
}

#[test]
fn guardian_evidence_registry_matches_python() {
    use guardian_core::guardian::contracts::{Evidence, Validate};
    use guardian_core::guardian::evidence::{
        Bounded, EvidenceRegistry, bounded, json_size, mentions_device, normalized_mac,
    };
    use guardian_core::pyjson::pydantic_json;
    let rows = rows("guardian_registry.jsonl");
    let (mut recorded, mut refused, mut macs, mut packed) = (0, 0, 0, 0);
    for row in rows {
        if let Some(items) = row.get("bounded_items") {
            /// A view whose wrapper grows once anything is counted, as the deployment item's does.
            #[derive(serde::Serialize)]
            struct Noted {
                items: Vec<String>,
                omitted: guardian_core::guardian::evidence::Counts,
                detail: &'static str,
            }
            let items: Vec<String> = serde_json::from_value(items.clone()).unwrap();
            let budget = row["budget"].as_i64().unwrap();
            let priority = |item: &String| (std::cmp::Reverse(item.chars().count()), item.clone());
            let category = |item: &String| {
                if item.len().is_multiple_of(2) {
                    "even"
                } else {
                    "odd"
                }
                .to_string()
            };
            let written =
                |view: Result<Value, _>| view.ok().map(|view: Value| pydantic_json(&view));
            let view = if row["noted"] == true {
                written(
                    bounded(items, budget, priority, category, |kept, omitted| Noted {
                        items: kept.to_vec(),
                        omitted: omitted.clone(),
                        detail: if omitted.is_empty() {
                            ""
                        } else {
                            "Some items are only counted"
                        },
                    })
                    .map(|view| serde_json::to_value(view).unwrap()),
                )
            } else {
                written(
                    bounded(items, budget, priority, category, Bounded::new)
                        .map(|view| serde_json::to_value(view).unwrap()),
                )
            };
            assert_eq!(view.as_deref(), row["view"].as_str(), "{row}");
            packed += 1;
            continue;
        }
        if let Some(input) = row.get("mac_input") {
            assert_eq!(
                normalized_mac(input),
                row["mac"].as_str().map(str::to_string),
                "{row}"
            );
            macs += 1;
            continue;
        }
        let mut registry = EvidenceRegistry::new();
        for op in row["ops"].as_array().unwrap() {
            if let Some(source) = op.get("reserve") {
                let id = registry.reserve(source.as_str().unwrap()).ok();
                assert_eq!(id.as_deref(), op["result"].as_str(), "{op}");
                continue;
            }
            let evidence = serde_json::from_str::<Evidence>(op["record"].as_str().unwrap())
                .ok()
                .filter(|evidence| evidence.validate().is_ok());
            let Some(evidence) = evidence else {
                assert!(op["result"].is_null(), "{op}");
                continue;
            };
            match registry.record(evidence) {
                Ok(evidence) => {
                    assert_eq!(op["result"], "ok", "{op}");
                    assert_eq!(json_size(&evidence), op["size"].as_i64().unwrap());
                    if let Some(json) = op["json"].as_str() {
                        assert_eq!(
                            pydantic_json(&serde_json::to_value(&evidence).unwrap()),
                            json
                        );
                    }
                    recorded += 1;
                }
                Err(error) => {
                    assert_eq!(Some(error.0.as_str()), op["result"].as_str(), "{op}");
                    refused += 1;
                }
            }
        }
        let kept = registry.evidence();
        let ids: Vec<&str> = kept.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(serde_json::json!(ids), row["evidence"]);
        let mentions: Vec<Vec<bool>> = kept
            .iter()
            .map(|e| {
                ["aabbccddeeff", "001122334455"]
                    .iter()
                    .map(|mac| mentions_device(e, mac))
                    .collect()
            })
            .collect();
        assert_eq!(serde_json::json!(mentions), row["mentions"], "{row}");
    }
    assert!(
        recorded > 200 && refused > 100 && macs > 10 && packed >= 400,
        "{recorded} {refused} {macs} {packed}"
    );
}

#[test]
fn guardian_ledgers_and_deployments_match_python() {
    use guardian_core::guardian::change::ChangeSet;
    use guardian_core::guardian::contracts::{
        AnchorSource, ExpectedDevice, ObligationStatus, RulePlan, RunAnchor, Target,
    };
    use guardian_core::guardian::deployment::{
        DeviceEventReceipt, ReplayFrame, expected_devices, pair_deployments, record_deployment,
        resolve_anchor,
    };
    use guardian_core::guardian::evidence::EvidenceRegistry;
    use guardian_core::guardian::ledger::{
        RowDevices, build_ledger, coverage, deterministic_view, ledger_view,
    };
    use guardian_core::guardian::moment::Moment;
    use guardian_core::pyjson::pydantic_json;
    use indexmap::IndexMap;
    use sha2::Digest as _;

    fn written<T: serde::Serialize>(value: &T) -> String {
        pydantic_json(&serde_json::to_value(value).unwrap())
    }
    fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> T {
        match value {
            Value::String(text) => serde_json::from_str(text).unwrap(),
            other => serde_json::from_value(other.clone()).unwrap(),
        }
    }

    let rows = rows("guardian_ledger.jsonl");
    assert!(rows.len() >= 300);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for row in rows {
        let change: ChangeSet = parse(&row["change"]);
        let receipts: Vec<DeviceEventReceipt> = row["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse)
            .collect();
        let as_of = Moment::parse(row["as_of"].as_str().unwrap()).unwrap();
        let anchor_time = Moment::parse(row["anchor_time"].as_str().unwrap()).unwrap();
        assert_eq!(
            written(&expected_devices(&receipts, "audit-1", as_of)),
            row["expected"].as_str().unwrap()
        );
        for (time, expected) in [None, Some(anchor_time)]
            .into_iter()
            .zip(row["anchors"].as_array().unwrap())
        {
            let anchor = resolve_anchor(&receipts, "audit-1", time, as_of, as_of);
            assert_eq!(written(&anchor), expected.as_str().unwrap());
        }
        let devices: Vec<ExpectedDevice> = parse(&row["devices"]);
        let plans: IndexMap<String, RulePlan> = parse(&row["plans"]);
        let anchor: AnchorSource = serde_json::from_value(row["anchor"].clone()).unwrap();
        let inputs: Vec<String> = parse(&row["inputs"]);
        let plans_valid = plans.values().all(|plan| {
            use guardian_core::guardian::contracts::Validate;
            plan.validate().is_ok()
        });
        let ledger = plans_valid
            .then(|| build_ledger(&change, &devices, &plans, anchor, &inputs).ok())
            .flatten();
        let Some(ledger) = ledger else {
            assert!(row["ledger"].is_null(), "{row}");
            *seen.entry("refused".into()).or_default() += 1;
            continue;
        };
        assert_eq!(written(&ledger), row["ledger"].as_str().unwrap(), "{row}");
        let reported: IndexMap<String, ObligationStatus> = parse(&row["reported"]);
        let covered = coverage(&ledger, &reported);
        assert_eq!(covered.as_str(), row["coverage"].as_str().unwrap());
        *seen.entry(covered.as_str().into()).or_default() += 1;
        let view = ledger_view(&ledger, &reported, row["view_budget"].as_i64().unwrap())
            .ok()
            .map(|view| written(&view));
        assert_eq!(view.as_deref(), row["view"].as_str(), "{row}");
        let deterministic = deterministic_view(
            &ledger,
            &reported,
            row["deterministic_budget"].as_i64().unwrap(),
        )
        .ok()
        .map(|view| written(&view));
        assert_eq!(
            deterministic.as_deref(),
            row["deterministic"].as_str(),
            "{row}"
        );
        let late: Vec<String> = parse(&row["late"]);
        let with_gaps = written(&ledger.with_gaps(&late).unwrap());
        assert_eq!(
            hex::encode(sha2::Sha256::digest(with_gaps.as_bytes())),
            row["with_gaps"].as_str().unwrap()
        );
        if let Some(plugin) = row.get("rule_plugin") {
            let local: IndexMap<String, ObligationStatus> = parse(&row["rule_local"]);
            let mapped = ledger
                .rule_statuses(plugin.as_str().unwrap(), &local)
                .ok()
                .map(|statuses| written(&statuses));
            assert_eq!(mapped.as_deref(), row["rule_statuses"].as_str(), "{row}");
        }
        let devices_of = RowDevices::of(&ledger);
        for probe in row["reached"].as_array().unwrap() {
            let target: Target = parse(&probe[0]);
            assert_eq!(serde_json::json!(devices_of.reached_by(&target)), probe[1]);
        }
        let frame = ReplayFrame {
            audit_id: "audit-1".into(),
            anchor: RunAnchor {
                changed_at: anchor_time,
                source: AnchorSource::Audit,
            },
            as_of,
        };
        let replay = pair_deployments(&receipts, &frame, &ledger);
        assert_eq!(written(&replay), row["replay"].as_str().unwrap(), "{row}");
        assert_eq!(
            written(&replay.statuses()),
            row["replay_statuses"].as_str().unwrap()
        );
        let mut registry = EvidenceRegistry::new();
        let conclusion = record_deployment(&replay, &frame, &mut registry).unwrap();
        assert_eq!(
            written(&conclusion),
            row["conclusion"].as_str().unwrap(),
            "{row}"
        );
        let evidence: Vec<String> = registry.evidence().iter().map(written).collect();
        assert_eq!(serde_json::json!(evidence), row["evidence"]);
        for device in &replay.devices {
            *seen.entry(format!("{:?}", device.state)).or_default() += 1;
        }
    }
    for kind in [
        "refused",
        "partial",
        "complete",
        "insufficient",
        "not_applicable",
        "Configured",
        "Failed",
        "Reverted",
        "Ambiguous",
        "Unknown",
    ] {
        assert!(
            seen.get(kind).copied().unwrap_or(0) >= 5,
            "{kind}: {seen:?}"
        );
    }
}

/// One scripted transport's state: what it answers and every request it was given, as the generator records them.
#[derive(Default)]
struct Script {
    tools: Value,
    result: Value,
    requests: Vec<Value>,
}

struct Scripted<'a>(&'a std::sync::Mutex<Script>);

/// A scripted answer: a string is the transport failing with that text.
fn scripted(
    answer: &Value,
) -> guardian_core::guardian::reader::BoxFuture<
    'static,
    Result<Value, guardian_core::guardian::reader::TransportError>,
> {
    let outcome = match answer {
        Value::String(text) => Err(guardian_core::guardian::reader::TransportError(
            text.clone(),
        )),
        other => Ok(other.clone()),
    };
    Box::pin(std::future::ready(outcome))
}

impl guardian_core::guardian::reader::McpTransport for Scripted<'_> {
    fn list_tools(
        &self,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        '_,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut script = self.0.lock().unwrap();
        script
            .requests
            .push(serde_json::json!(["list_tools", timeout, max_bytes]));
        scripted(&script.tools)
    }

    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: &'a serde_json::Map<String, Value>,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        'a,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut script = self.0.lock().unwrap();
        script.requests.push(serde_json::json!([
            "call_tool",
            name,
            arguments,
            timeout,
            max_bytes
        ]));
        scripted(&script.result)
    }
}

impl guardian_core::guardian::reader::RuleTransport for Scripted<'_> {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a indexmap::IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        'a,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut script = self.0.lock().unwrap();
        script.requests.push(serde_json::json!([
            "fetch", path, params, timeout, max_bytes
        ]));
        scripted(&script.result)
    }
}

/// Runs a future whose transports answer at once.
fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a scripted transport never waits"),
    }
}

/// Values compared as written, so that key order counts.
fn written(value: &Value) -> String {
    serde_json::to_string(value).unwrap()
}

#[test]
fn guardian_reader_matches_python() {
    use guardian_core::guardian::contracts::{Evidence, Validate};
    use guardian_core::guardian::evidence::EvidenceRegistry;
    use guardian_core::guardian::moment::Moment;
    use guardian_core::guardian::reader::{
        Deadlines, ReadError, Reader, ReaderSetup, RuleRead, SiteAuthority, evidence_windows,
    };
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    let outcome =
        |result: Result<Evidence, ReadError>, step: &Value, done: &mut [usize; 3]| match result {
            Ok(evidence) => {
                assert_eq!(
                    Some(written(&serde_json::to_value(&evidence).unwrap()).as_str()),
                    step["evidence"].as_str(),
                    "{step}"
                );
                done[0] += 1;
                Some(evidence)
            }
            Err(ReadError::Rejected { category, detail }) => {
                assert_eq!(
                    json!([category.as_str(), detail]),
                    step["rejected"],
                    "{step}"
                );
                done[1] += 1;
                None
            }
            Err(ReadError::DeadlineExpired(text)) => {
                assert_eq!(Some(text.as_str()), step["deadline"].as_str(), "{step}");
                done[2] += 1;
                None
            }
            Err(ReadError::Evidence(error)) => panic!("{error}: {step}"),
        };
    let rows = rows("guardian_reader.jsonl");
    assert!(rows.len() >= 200);
    let (mut calls, mut reads, mut invalid, mut catalogues) = ([0; 3], [0; 3], 0, 0);
    for row in rows {
        let session: Value = serde_json::from_str(row["session"].as_str().unwrap()).unwrap();
        let mcp = Mutex::new(Script {
            tools: session["mcp"].clone(),
            ..Script::default()
        });
        let rules = Mutex::new(Script::default());
        let now = Arc::new(Mutex::new(0.0_f64));
        let clock = Arc::clone(&now);
        let authority = &session["authority"];
        let mut registry = EvidenceRegistry::new();
        let mut reader = Reader::new(
            ReaderSetup {
                org_id: session["org"].as_str().unwrap().to_string(),
                authority: SiteAuthority {
                    site_ids: strings(&authority["site_ids"]).into_iter().collect(),
                    org_wide: authority["org_wide"].as_bool().unwrap(),
                },
                windows: evidence_windows(
                    Moment::parse(session["changed_at"].as_str().unwrap()).unwrap(),
                    Moment::parse(session["as_of"].as_str().unwrap()).unwrap(),
                ),
                deadlines: Deadlines {
                    rule: session["deadlines"]["rule"].as_f64().unwrap(),
                    agent: session["deadlines"]["agent"].as_f64().unwrap(),
                },
                rule_allowances: serde_json::from_value(session["allowances"].clone()).unwrap(),
                mcp: (!session["mcp"].is_null()).then(|| {
                    Box::new(Scripted(&mcp))
                        as Box<dyn guardian_core::guardian::reader::McpTransport>
                }),
                rules: (session["rules"] == true).then(|| {
                    Box::new(Scripted(&rules))
                        as Box<dyn guardian_core::guardian::reader::RuleTransport>
                }),
                clock: Box::new(move || *clock.lock().unwrap()),
                secrets: strings(&session["secrets"]),
            },
            &mut registry,
        );
        for step in session["steps"].as_array().unwrap() {
            *now.lock().unwrap() = step["clock"].as_f64().unwrap();
            let before = (
                mcp.lock().unwrap().requests.len(),
                rules.lock().unwrap().requests.len(),
            );
            let op = step["op"].as_str().unwrap();
            let script = match op {
                "call" => {
                    if let Some(answer) = step.get("answer") {
                        mcp.lock().unwrap().result = answer.clone();
                    }
                    let arguments = step["arguments"].as_object().unwrap();
                    let result = ready(reader.call(step["tool"].as_str().unwrap(), arguments));
                    outcome(result, step, &mut calls);
                    Some((&mcp, before.0))
                }
                "read" => {
                    let parsed = serde_json::from_value::<RuleRead>(step["request"].clone())
                        .ok()
                        .filter(|request| request.validate().is_ok());
                    let Some(parsed) = parsed else {
                        assert_eq!(step["invalid"], true, "{step}");
                        invalid += 1;
                        continue;
                    };
                    assert!(step.get("invalid").is_none(), "{step}");
                    if let Some(answer) = step.get("answer") {
                        rules.lock().unwrap().result = answer.clone();
                    }
                    let result = ready(reader.read(&parsed));
                    if let Some(evidence) = outcome(result, step, &mut reads) {
                        let full = Value::Object(reader.full_result(&evidence));
                        assert_eq!(written(&full), written(&step["full_result"]), "{step}");
                    }
                    Some((&rules, before.1))
                }
                "drop" => {
                    let names = strings(&step["names"]);
                    let dropped = reader.drop_tools(&names, step["reason"].as_str().unwrap());
                    let names: Vec<&String> = dropped.tools.keys().collect();
                    let found = json!({"tools": names, "rejected": dropped.rejected});
                    assert_eq!(written(&found), written(&step["catalogue"]), "{step}");
                    None
                }
                "tools" => {
                    let found = ready(reader.tools());
                    let schemas: serde_json::Map<String, Value> = found
                        .tools
                        .iter()
                        .map(|(name, spec)| {
                            (name.clone(), Value::Object(spec.prompt_schema.clone()))
                        })
                        .collect();
                    let found = json!({"tools": schemas, "rejected": found.rejected});
                    assert_eq!(written(&found), written(&step["catalogue"]), "{step}");
                    catalogues += 1;
                    Some((&mcp, before.0))
                }
                other => panic!("{other}"),
            };
            if let Some((script, before)) = script {
                let made = Value::Array(script.lock().unwrap().requests[before..].to_vec());
                let expected = step.get("requests").cloned().unwrap_or(json!([]));
                assert_eq!(written(&made), written(&expected), "{step}");
            }
        }
        assert_eq!(
            serde_json::to_value(reader.budget()).unwrap(),
            session["budget"],
            "{session}"
        );
        assert_eq!(json!(reader.catalogue_calls()), session["catalogue_calls"]);
    }
    assert!(
        calls[0] > 80 && reads[0] > 40 && calls[1] > 500 && reads[1] > 300,
        "{calls:?} {reads:?}"
    );
    assert!(calls[2] + reads[2] > 30 && invalid > 50 && catalogues > 200);
}

/// A rule transport that hands back recorded answers in call order and records every request.
struct Answers<'a>(&'a std::sync::Mutex<(std::collections::VecDeque<Value>, Vec<Value>)>);

impl guardian_core::guardian::reader::RuleTransport for Answers<'_> {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a indexmap::IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        'a,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut state = self.0.lock().unwrap();
        state.1.push(serde_json::json!([
            "fetch", path, params, timeout, max_bytes
        ]));
        let answer = state.0.pop_front().expect("a recorded answer");
        scripted(&answer)
    }
}

#[test]
fn guardian_plugins_match_python() {
    use guardian_core::guardian::change::{ObjectChange, Scope, build_change_set};
    use guardian_core::guardian::contracts::ExpectedDevice;
    use guardian_core::guardian::evidence::EvidenceRegistry;
    use guardian_core::guardian::moment::Moment;
    use guardian_core::guardian::plugins::{base, plugins};
    use guardian_core::guardian::reader::{
        Deadlines, Reader, ReaderSetup, SiteAuthority, evidence_windows,
    };
    use std::sync::Mutex;

    let rows = rows("guardian_plugins.jsonl");
    assert!(rows.len() >= 300);
    let text = |v: &Value| v.as_str().map(str::to_string);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for row in rows {
        let session: Value = serde_json::from_str(row["session"].as_str().unwrap()).unwrap();
        let changes = session["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| ObjectChange {
                logical_object_id: text(&item["logical_object_id"]).unwrap(),
                scope: if item["scope"] == "site" {
                    Scope::Site
                } else {
                    Scope::Org
                },
                object_type: text(&item["object_type"]).unwrap(),
                name: text(&item["name"]).unwrap(),
                version: item["version"].as_i64().unwrap(),
                before: configuration(&item["before"]),
                after: configuration(&item["after"]),
                site_id: text(&item["site_id"]),
                device_mac: text(&item["device_mac"]),
                mist_id: text(&item["mist_id"]),
            })
            .collect();
        let change = build_change_set(changes).unwrap();
        let devices: Vec<ExpectedDevice> =
            serde_json::from_value(session["devices"].clone()).unwrap();
        let answers = Mutex::new((
            session["answers"]
                .as_array()
                .unwrap()
                .iter()
                .cloned()
                .collect(),
            Vec::new(),
        ));
        let authority = &session["authority"];
        let mut registry = EvidenceRegistry::new();
        let set = plugins();
        let mut reader = Reader::new(
            ReaderSetup {
                org_id: session["org"].as_str().unwrap().to_string(),
                authority: SiteAuthority {
                    site_ids: strings(&authority["site_ids"]).into_iter().collect(),
                    org_wide: authority["org_wide"].as_bool().unwrap(),
                },
                windows: evidence_windows(
                    Moment::parse(session["changed_at"].as_str().unwrap()).unwrap(),
                    Moment::parse(session["as_of"].as_str().unwrap()).unwrap(),
                ),
                deadlines: Deadlines {
                    rule: 1000.0,
                    agent: 1000.0,
                },
                rule_allowances: base::rule_allowances(&set).unwrap(),
                mcp: None,
                rules: (session["rules"] == true).then(|| {
                    Box::new(Answers(&answers))
                        as Box<dyn guardian_core::guardian::reader::RuleTransport>
                }),
                clock: Box::new(|| 0.0),
                secrets: vec!["s3cr3t-T0KEN-value".to_string()],
            },
            &mut registry,
        );
        let run = ready(base::run_rules(&set, &change, &devices, &mut reader));
        let state = answers.lock().unwrap();
        assert!(state.0.is_empty(), "{session}");
        assert_eq!(
            written(&Value::Array(state.1.clone())),
            written(&session["requests"]),
            "{session}"
        );
        let plans: serde_json::Map<String, Value> = run
            .plans
            .iter()
            .map(|(id, plan)| (id.clone(), plan.to_value()))
            .collect();
        assert_eq!(
            written(&Value::Object(plans)),
            written(&session["plans"]),
            "{session}"
        );
        let evidence: serde_json::Map<String, Value> = run
            .evidence
            .iter()
            .map(|(id, items)| {
                let items = items
                    .iter()
                    .map(|item| Value::String(written(&serde_json::to_value(item).unwrap())))
                    .collect();
                (id.clone(), Value::Array(items))
            })
            .collect();
        assert_eq!(
            written(&Value::Object(evidence)),
            written(&session["evidence"]),
            "{session}"
        );
        for (id, conclusion) in &run.conclusions {
            let made = written(&serde_json::to_value(conclusion).unwrap());
            assert_eq!(
                Some(made.as_str()),
                session["conclusions"][id].as_str(),
                "{id}: {session}"
            );
            let peak = serde_json::to_value(conclusion.peak).unwrap();
            *seen
                .entry(format!("{id} {}", peak.as_str().unwrap()))
                .or_default() += 1;
            for status in conclusion.statuses.values() {
                let status = serde_json::to_value(status.status).unwrap();
                *seen
                    .entry(format!("{id} {}", status.as_str().unwrap()))
                    .or_default() += 1;
            }
        }
        assert_eq!(
            run.conclusions.len(),
            session["conclusions"].as_object().unwrap().len()
        );
    }
    for (key, least) in [
        ("switch-port warning", 5),
        ("switch-port critical", 1),
        ("switch-port satisfied", 5),
        ("wlan-auth warning", 3),
        ("wlan-auth not_exercised", 2),
        ("wlan-auth satisfied", 30),
        ("wlan-removal warning", 10),
        ("wlan-removal satisfied", 40),
        ("dns none", 50),
    ] {
        assert!(
            seen.get(key).copied().unwrap_or(0) >= least,
            "{key}: {seen:?}"
        );
    }
}

/// An MCP transport that lists a recorded catalogue and hands back recorded answers in call order.
struct Replayed<'a>(&'a std::sync::Mutex<(Value, std::collections::VecDeque<Value>, Vec<Value>)>);

impl guardian_core::guardian::reader::McpTransport for Replayed<'_> {
    fn list_tools(
        &self,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        '_,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut state = self.0.lock().unwrap();
        state
            .2
            .push(serde_json::json!(["list_tools", timeout, max_bytes]));
        scripted(&state.0.clone())
    }

    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: &'a serde_json::Map<String, Value>,
        timeout: f64,
        max_bytes: usize,
    ) -> guardian_core::guardian::reader::BoxFuture<
        'a,
        Result<Value, guardian_core::guardian::reader::TransportError>,
    > {
        let mut state = self.0.lock().unwrap();
        state.2.push(serde_json::json!([
            "call_tool",
            name,
            arguments,
            timeout,
            max_bytes
        ]));
        let answer = state.1.pop_front().expect("a recorded answer");
        scripted(&answer)
    }
}

/// A model that gives the recorded answers in turn order and keeps every user prompt it was shown.
struct ReplayedModel(std::sync::Mutex<(std::collections::VecDeque<Value>, Vec<String>)>);

impl guardian_core::guardian::agent::ModelClient for ReplayedModel {
    fn complete<'a>(
        &'a self,
        _system: &'a str,
        user: &'a str,
    ) -> guardian_core::guardian::reader::BoxFuture<
        'a,
        Result<String, guardian_core::guardian::agent::ModelError>,
    > {
        let mut state = self.0.lock().unwrap();
        state.1.push(user.to_string());
        let answer = state.0.pop_front().expect("a recorded model answer");
        let outcome = match (answer.get("output"), answer.get("error")) {
            (Some(Value::String(output)), _) => Ok(output.clone()),
            (_, Some(Value::String(error))) => {
                Err(guardian_core::guardian::agent::ModelError(error.clone()))
            }
            _ => panic!("{answer}"),
        };
        Box::pin(std::future::ready(outcome))
    }
}

#[test]
fn guardian_agent_matches_python() {
    use guardian_core::guardian::agent::{AgentBounds, AgentInputs, ModelClient, run_agent};
    use guardian_core::guardian::contracts::Evidence;
    use guardian_core::guardian::evidence::EvidenceRegistry;
    use guardian_core::guardian::moment::Moment;
    use guardian_core::guardian::reader::{
        Deadlines, McpTransport, Reader, ReaderSetup, SiteAuthority, evidence_windows,
    };
    use serde_json::json;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex};

    let mut rows = rows("guardian_agent.jsonl").into_iter();
    let header = rows.next().unwrap();
    let catalogue: Vec<Value> =
        serde_json::from_str(header["catalogue"].as_str().unwrap()).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut sessions = 0;
    for row in rows {
        sessions += 1;
        let session: Value = serde_json::from_str(row["session"].as_str().unwrap()).unwrap();
        let mut registry = EvidenceRegistry::new();
        let seeds = session["seeds"].as_array().unwrap();
        for seed in seeds {
            let mut item = seed["evidence"].clone();
            let source = item["source"].as_str().unwrap().to_string();
            item["id"] = json!(registry.reserve(&source).unwrap());
            let pad = seed["pad"].as_u64().unwrap() as usize;
            if pad > 0 {
                item["payload"]["pad"] = json!("p".repeat(pad));
            }
            let evidence: Evidence = serde_json::from_value(item).unwrap();
            let recorded = registry.record(evidence);
            assert_eq!(
                recorded.is_ok(),
                seed["recorded"] == true,
                "{recorded:?} {seed}"
            );
        }
        let tools = match &session["tools"] {
            Value::Object(found) => {
                let names = strings(&found["names"]);
                let listed: Vec<&Value> = names
                    .iter()
                    .map(|name| {
                        catalogue
                            .iter()
                            .find(|tool| tool["name"] == *name.as_str())
                            .unwrap()
                    })
                    .collect();
                json!({"tools": listed})
            }
            other => other.clone(),
        };
        let answers: VecDeque<Value> = session["answers"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        let mcp = Mutex::new((tools, answers, Vec::new()));
        let times: Arc<Mutex<(VecDeque<f64>, f64)>> = Arc::new(Mutex::new((
            session["clock"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_f64().unwrap())
                .collect(),
            0.0,
        )));
        let (agent_times, reader_times) = (Arc::clone(&times), Arc::clone(&times));
        let reader_now = session["reader_now"].as_f64().unwrap();
        let authority = &session["authority"];
        let secrets = strings(&session["secrets"]);
        let mut reader = Reader::new(
            ReaderSetup {
                org_id: session["org"].as_str().unwrap().to_string(),
                authority: SiteAuthority {
                    site_ids: strings(&authority["site_ids"]).into_iter().collect(),
                    org_wide: authority["org_wide"].as_bool().unwrap(),
                },
                windows: evidence_windows(
                    Moment::parse(session["changed_at"].as_str().unwrap()).unwrap(),
                    Moment::parse(session["as_of"].as_str().unwrap()).unwrap(),
                ),
                deadlines: Deadlines {
                    rule: session["deadlines"]["rule"].as_f64().unwrap(),
                    agent: session["deadlines"]["agent"].as_f64().unwrap(),
                },
                rule_allowances: indexmap::IndexMap::new(),
                mcp: (!session["tools"].is_null())
                    .then(|| Box::new(Replayed(&mcp)) as Box<dyn McpTransport>),
                rules: None,
                clock: Box::new(move || reader_times.lock().unwrap().1 + reader_now),
                secrets: secrets.clone(),
            },
            &mut registry,
        );
        let inputs = AgentInputs {
            change: serde_json::from_value(session["inputs"]["change"].clone()).unwrap(),
            deterministic: serde_json::from_value(session["inputs"]["deterministic"].clone())
                .unwrap(),
            hints: serde_json::from_value(session["inputs"]["hints"].clone()).unwrap(),
        };
        let model = session["model"].as_array().map(|answers| {
            ReplayedModel(Mutex::new((answers.iter().cloned().collect(), Vec::new())))
        });
        let clock = move || {
            let mut state = agent_times.lock().unwrap();
            let now = state.0.pop_front().expect("a recorded clock reading");
            state.1 = now;
            now
        };
        let bounds = AgentBounds {
            deadline: session["deadline"].as_f64().unwrap(),
            clock: &clock,
            secrets: &secrets,
            catalogue_budget: session["catalogue_budget"].as_i64().unwrap(),
        };
        let run = ready(run_agent(
            model.as_ref().map(|model| model as &dyn ModelClient),
            &mut reader,
            &inputs,
            &bounds,
        ));
        let steps = serde_json::to_value(&run.steps).unwrap();
        if let (true, Some(model), Some(prompts)) = (
            written(&steps) != written(&session["steps"]),
            &model,
            session.get("prompts"),
        ) {
            // Prompts are recorded only by a debugging run of the generator (GUARDIAN_AGENT_PROMPTS).
            let shown = &model.0.lock().unwrap().1;
            for (rust, python) in shown.iter().zip(strings(prompts)) {
                assert_eq!(rust, &python, "prompt");
            }
        }
        assert_eq!(written(&steps), written(&session["steps"]), "{session}");
        let conclusion = serde_json::to_value(&run.conclusion).unwrap();
        assert_eq!(
            written(&conclusion),
            written(&session["conclusion"]),
            "{session}"
        );
        assert_eq!(json!(run.turns), session["turns"]);
        assert_eq!(
            serde_json::to_value(reader.budget()).unwrap(),
            session["budget"],
            "{session}"
        );
        let made: Vec<Value> = reader
            .registry()
            .evidence()
            .iter()
            .filter(|item| item.id[1..].parse::<usize>().unwrap() > seeds.len())
            .map(|item| serde_json::to_value(item).unwrap())
            .collect();
        assert_eq!(
            written(&json!(made)),
            written(&session["evidence"]),
            "{session}"
        );
        let state = mcp.lock().unwrap();
        assert_eq!(
            written(&json!(state.2)),
            written(&session["requests"]),
            "{session}"
        );
        assert!(
            state.1.is_empty() && times.lock().unwrap().0.is_empty(),
            "{session}"
        );
        if let Some(model) = &model {
            assert!(model.0.lock().unwrap().0.is_empty(), "{session}");
        }
        let mut count = |key: String| *seen.entry(key).or_default() += 1;
        count(format!("concluded {}", run.conclusion.concluded));
        for step in &run.steps {
            count(
                step.rejection
                    .map_or("accepted".to_string(), |r| r.as_str().to_string()),
            );
            if step.evidence_id.is_some() {
                count("recorded call".into());
            }
            if !step.withheld_evidence_ids.is_empty() {
                count("withheld".into());
            }
        }
        if let Some(reason) = &run.conclusion.reason {
            count(
                reason
                    .split_whitespace()
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        if run
            .conclusion
            .gaps
            .iter()
            .any(|gap| gap.contains("were not stored"))
        {
            count("trimmed".into());
        }
    }
    assert!(sessions >= 200, "{sessions}");
    for (key, least) in [
        ("concluded true", 100),
        ("accepted", 150),
        ("recorded call", 60),
        ("withheld", 40),
        ("trimmed", 10),
        ("json_invalid", 15),
        ("schema_mismatch", 30),
        ("tool_not_allowed", 50),
        ("out_of_scope", 30),
        ("argument_invalid", 15),
        ("report_required", 20),
        ("citation_invalid", 15),
        ("citation_required", 30),
        ("coverage_required", 3),
        ("device_not_in_evidence", 5),
        ("severity_order", 20),
        ("The provider failed: rate", 3),
        ("The agent turn failed:", 2),
        ("The agent phase deadline", 15),
        ("No AI runtime is", 3),
        ("The agent did not", 10),
    ] {
        assert!(
            seen.get(key).copied().unwrap_or(0) >= least,
            "{key}: {seen:?}"
        );
    }
}

#[test]
fn guardian_compositions_match_python() {
    use guardian_core::guardian::composition::{DeviceSeverity, Inputs, compose};
    use guardian_core::guardian::contracts::{AgentConclusion, Conclusion, Coverage, Evidence};
    use serde_json::json;

    let rows = rows("guardian_composition.jsonl");
    assert!(rows.len() >= 500);
    let mut refused = 0;
    let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for row in rows {
        let case: Value = serde_json::from_str(row["composition"].as_str().unwrap()).unwrap();
        let inputs = &case["inputs"];
        let evidence: Vec<Evidence> = inputs["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|brief| {
                let mut item = brief.clone();
                item["title"] = json!("t");
                item["captured_at"] = json!("2026-09-16T05:41:35Z");
                item["representation"] = json!("full");
                if item["collection"] == "error" {
                    item["detail"] = json!("failed");
                }
                serde_json::from_value(item).unwrap()
            })
            .collect();
        let monitoring: Option<Conclusion> =
            serde_json::from_value(inputs["monitoring"].clone()).unwrap();
        let deployment: Option<Conclusion> =
            serde_json::from_value(inputs["deployment"].clone()).unwrap();
        let rules: indexmap::IndexMap<String, Conclusion> =
            serde_json::from_value(inputs["rules"].clone()).unwrap();
        let agent: Option<AgentConclusion> =
            serde_json::from_value(inputs["agent"].clone()).unwrap();
        let devices: Vec<DeviceSeverity> =
            serde_json::from_value(inputs["devices"].clone()).unwrap();
        let coverage: Coverage = serde_json::from_value(inputs["coverage"].clone()).unwrap();
        let verdict = compose(
            coverage,
            &Inputs {
                monitoring: monitoring.as_ref(),
                deployment: deployment.as_ref(),
                rules: Some(&rules),
                agent: agent.as_ref(),
                evidence: &evidence,
                devices: &devices,
                core_gaps: &strings(&inputs["core_gaps"]),
            },
        );
        match verdict {
            Ok(verdict) => {
                assert_eq!(
                    written(&serde_json::to_value(&verdict).unwrap()),
                    written(&case["verdict"]),
                    "{case}"
                );
                let texts: Vec<&str> = verdict.gaps.iter().map(|g| g.text.as_str()).collect();
                for (key, hit) in [
                    (
                        "medium",
                        verdict.confidence
                            == guardian_core::guardian::contracts::Confidence::Medium,
                    ),
                    ("agent", verdict.sources.iter().any(|s| s == "agent")),
                    ("omitted", verdict.impacted_devices_omitted > 0),
                    ("truncated", texts.iter().any(|t| t.contains("further gap"))),
                    (
                        "unidentified",
                        texts.iter().any(|t| t.contains("could not be listed")),
                    ),
                    (
                        "below",
                        texts.iter().any(|t| t.contains("below the published")),
                    ),
                    (
                        "not exercised",
                        verdict.summary.starts_with("The change was not"),
                    ),
                ] {
                    *seen.entry(key).or_default() += usize::from(hit);
                }
            }
            Err(error) => {
                assert!(case["verdict"].get("error").is_some(), "{error}: {case}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 0);
    for key in [
        "medium",
        "agent",
        "omitted",
        "truncated",
        "unidentified",
        "below",
        "not exercised",
    ] {
        assert!(seen.get(key).copied().unwrap_or(0) >= 10, "{key}: {seen:?}");
    }
}

#[test]
fn guardian_reports_match_python() {
    use guardian_core::guardian::report::{ReportedRun, render_report};

    let rows = rows("guardian_report.jsonl");
    assert!(rows.len() >= 200);
    let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for row in rows {
        let case: Value = serde_json::from_str(row["report"].as_str().unwrap()).unwrap();
        let run: ReportedRun = serde_json::from_value(case["run"].clone()).unwrap();
        let mut report = serde_json::to_value(render_report(&run)).unwrap();
        // The outage sites replace Python's per-device monitoring rows, so that section is checked on its own.
        report.as_object_mut().unwrap().shift_remove("sites");
        assert_eq!(written(&report), written(&case["report"]), "{case}");
        for (key, hit) in [
            ("no verdict", report["header"].is_null()),
            ("ai summary", !report["summary"]["ai"].is_null()),
            ("cut", report["change"]["omitted"].as_i64() > Some(0)),
            (
                "findings",
                !report["findings"]["items"].as_array().unwrap().is_empty(),
            ),
            ("unfound", !report["findings"]["explanation"].is_null()),
        ] {
            *seen.entry(key).or_default() += usize::from(hit);
        }
    }
    for key in ["no verdict", "ai summary", "cut", "findings", "unfound"] {
        assert!(seen.get(key).copied().unwrap_or(0) >= 10, "{key}: {seen:?}");
    }
}

#[test]
fn guardian_repository_writes_match_python() {
    use bson::oid::ObjectId;
    use bson::{Bson, DateTime, Document};
    use guardian_core::guardian::contracts::RunKind;
    use guardian_core::guardian::repository::{
        self as repo, ClaimFence, CommittedAttempt, Outcome, Read, Update, Write,
    };

    fn bson(value: &Value) -> Bson {
        Bson::try_from(value.clone()).unwrap()
    }
    fn ext(value: Bson) -> Value {
        value.into_canonical_extjson()
    }
    fn oid(value: &Value) -> ObjectId {
        bson(value).as_object_id().unwrap()
    }
    fn date(value: &Value) -> DateTime {
        *bson(value).as_datetime().unwrap()
    }
    fn opt_date(value: &Value) -> Option<DateTime> {
        (!value.is_null()).then(|| date(value))
    }
    fn text(value: &Value) -> &str {
        value.as_str().unwrap()
    }
    fn opt_text(value: &Value) -> Option<&str> {
        value.as_str()
    }
    fn kind(value: &Value) -> RunKind {
        if text(value) == "early" {
            RunKind::Early
        } else {
            RunKind::Final
        }
    }
    fn document(value: &Value) -> Document {
        bson(value).as_document().unwrap().clone()
    }
    fn attempt(value: &Value) -> Option<i64> {
        (!value.is_null()).then(|| bson(value).as_i32().map(i64::from).unwrap())
    }
    fn written(write: Write) -> Value {
        let update = match write.update {
            Update::Pipeline(stages) => {
                Bson::Array(stages.into_iter().map(Bson::Document).collect())
            }
            Update::Document(update) => Bson::Document(update),
        };
        serde_json::json!({"filter": ext(write.filter.into()), "update": ext(update), "upsert": write.upsert})
    }
    fn read(read: Read) -> Value {
        let sort: Vec<Value> = read
            .sort
            .iter()
            .map(|(name, order)| serde_json::json!([name, order.as_i32().unwrap()]))
            .collect();
        serde_json::json!({
            "filter": ext(read.filter.into()),
            "projection": read.projection.map_or(Value::Null, |p| ext(p.into())),
            "sort": sort,
        })
    }
    fn outcome(result: Result<Value, repo::RepositoryError>) -> Value {
        result.unwrap_or_else(|error| serde_json::json!({"error": error.0}))
    }

    let rows = rows("guardian_repository.jsonl");
    assert!(rows.len() >= 900);
    let mut refused: std::collections::BTreeMap<String, usize> = Default::default();
    for row in &rows {
        let builder = text(&row["builder"]);
        let args = &row["args"];
        let fence = || {
            let f = &args["fence"];
            ClaimFence::new(oid(&f["root_id"]), oid(&f["token"]), attempt(&f["attempt"]))
        };
        let committed = || {
            let a = &args["attempt"];
            let built = CommittedAttempt {
                token: oid(&a["token"]),
                organization_id: oid(&a["organization_id"]),
                investigation_id: oid(&a["investigation_id"]),
                audit_id: text(&a["audit_id"]).to_string(),
                kind: kind(&a["kind"]),
                attempt: attempt(&a["attempt"]).unwrap(),
                started_at: date(&a["started_at"]),
                retained_until: opt_date(&a["retained_until"]),
            };
            built.check().unwrap();
            built
        };
        let got = match builder {
            "ensure" => written(repo::ensure_investigation(
                oid(&args["organization_id"]),
                text(&args["audit_id"]),
                date(&args["changed_at"]),
                args["anchor_known"].as_bool().unwrap(),
                date(&args["now"]),
                opt_date(&args["retained_until"]),
            )),
            "due" => {
                serde_json::json!({"filter": ext(repo::due_candidates_filter(date(&args["now"])).into())})
            }
            "nothing_due" => written(repo::nothing_due(oid(&args["root_id"]))),
            "lease" => written(repo::lease(
                oid(&args["root_id"]),
                kind(&args["kind"]),
                oid(&args["token"]),
            )),
            "release" => outcome(fence().and_then(|f| repo::release(&f)).map(written)),
            "commit" => outcome(
                fence()
                    .and_then(|f| repo::commit_attempt(&f, kind(&args["kind"])))
                    .map(written),
            ),
            "commit_applied" => outcome(
                fence()
                    .and_then(|f| repo::commit_applied_filter(&f))
                    .map(|filter| serde_json::json!({"filter": ext(filter.into())})),
            ),
            "recover" => outcome(
                fence()
                    .and_then(|f| repo::recover_uncommitted_claim(&f))
                    .map(written),
            ),
            "expired" => outcome(
                fence()
                    .and_then(|f| repo::expired_committed_claim_filter(&f))
                    .map(|filter| serde_json::json!({"filter": ext(filter.into())})),
            ),
            "claimed" => outcome(
                fence()
                    .and_then(|f| repo::claimed_run(&f, oid(&args["organization_id"])))
                    .map(|filter| serde_json::json!({"filter": ext(filter.into())})),
            ),
            "publish_failed" => outcome(
                fence()
                    .and_then(|f| repo::publish_failed_run(&f))
                    .map(written),
            ),
            "for_audits" => {
                let ids: Vec<String> = strings(&args["audit_ids"]);
                read(repo::investigations_for_audits(
                    oid(&args["organization_id"]),
                    &ids,
                ))
            }
            "identity" => read(repo::investigation_identity(
                oid(&args["organization_id"]),
                text(&args["audit_id"]),
            )),
            "runs" => read(repo::investigation_runs(
                oid(&args["root_id"]),
                oid(&args["organization_id"]),
            )),
            "run" => read(repo::run_in_investigation(
                oid(&args["run_id"]),
                oid(&args["root_id"]),
                oid(&args["organization_id"]),
            )),
            "published" => {
                let pointers: Vec<(ObjectId, ObjectId)> = args["pointers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| (oid(&pair[0]), oid(&pair[1])))
                    .collect();
                read(repo::published_runs(
                    &pointers,
                    oid(&args["organization_id"]),
                ))
            }
            "last_failed" => read(repo::last_failed_final_run(
                oid(&args["root_id"]),
                oid(&args["organization_id"]),
            )),
            "publish_succeeded" => outcome(
                fence()
                    .and_then(|f| {
                        repo::publish_succeeded_run(
                            &f,
                            kind(&args["kind"]),
                            &document(&args["result"]),
                            opt_text(&args["status_reason"]),
                        )
                    })
                    .map(written),
            ),
            "exhaust" => outcome(
                repo::exhaust_final_attempts(
                    oid(&args["root_id"]),
                    text(&args["last_failure_reason"]),
                )
                .map(written),
            ),
            "running" => serde_json::json!({
                "document": ext(repo::running_run_document(&committed(), date(&args["now"])).into())
            }),
            "abandoned" => serde_json::json!({
                "document": ext(repo::abandoned_run_document(&committed(), date(&args["now"])).into())
            }),
            "finalize" => {
                let state = match text(&args["state"]) {
                    "succeeded" => Some(Outcome::Succeeded),
                    "failed" => Some(Outcome::Failed),
                    _ => None,
                };
                match state {
                    // The outcome type has no other state, which Python refuses at run time instead.
                    None => serde_json::json!({
                        "error": "Finalization moves a running run to the terminal state succeeded or failed"
                    }),
                    Some(state) => outcome(
                        repo::finalize_run(
                            oid(&args["token"]),
                            state,
                            &document(&args["fields"]),
                            opt_text(&args["failure_reason"]),
                        )
                        .map(written),
                    ),
                }
            }
            "abandon" => written(repo::abandon_running_run(oid(&args["token"]))),
            other => panic!("unknown builder {other}"),
        };
        let mut expected = row.as_object().unwrap().clone();
        expected.shift_remove("builder");
        expected.shift_remove("args");
        if let Some(error) = expected.get("error") {
            *refused
                .entry(error.as_str().unwrap().to_string())
                .or_default() += 1;
        }
        assert_eq!(got, Value::Object(expected), "{builder} {args}");
    }
    for message in [
        "A committed attempt is numbered 1 to 2",
        "This transition needs an uncommitted claim",
        "This transition needs a committed claim",
        "A published result describes the run it points at",
        "A final publication needs a bounded single-line status reason",
        "An early publication sets no status reason",
        "Exhaustion reports the last final run's bounded failure reason",
        "A succeeded run needs a verdict",
        "A succeeded run has no failure reason",
        "A failed run needs a bounded single-line failure reason",
    ] {
        assert!(
            refused.get(message).copied().unwrap_or(0) >= 3,
            "{message}: {refused:?}"
        );
    }
    assert!(
        refused
            .keys()
            .any(|m| m.starts_with("Not a run outcome field: ")),
        "{refused:?}"
    );
}

#[test]
fn guardian_impact_hints_match_python() {
    use guardian_core::guardian::change::{ObjectChange, Scope, build_change_set};
    use guardian_core::guardian::impact_rules::agent_hints;
    let rows = rows("guardian_impact.jsonl");
    assert!(rows.len() >= 600);
    let text = |v: &Value| v.as_str().map(str::to_string);
    let mut counts = [0usize; 4];
    for row in rows {
        let changes = row["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| ObjectChange {
                logical_object_id: text(&item["logical_object_id"]).unwrap(),
                scope: if item["scope"] == "site" {
                    Scope::Site
                } else {
                    Scope::Org
                },
                object_type: text(&item["object_type"]).unwrap(),
                name: text(&item["name"]).unwrap(),
                version: item["version"].as_i64().unwrap(),
                before: configuration(&item["before"]),
                after: configuration(&item["after"]),
                site_id: text(&item["site_id"]),
                device_mac: text(&item["device_mac"]),
                mist_id: text(&item["mist_id"]),
            })
            .collect();
        let hints = build_change_set(changes)
            .ok()
            .map(|set| serde_json::to_value(agent_hints(&set)).unwrap());
        assert_eq!(
            hints.as_ref(),
            Some(&row["hints"]).filter(|v| !v.is_null()),
            "{row}"
        );
        if let Some(Value::Object(hints)) = &hints {
            counts[hints.len().min(3)] += 1;
            assert_eq!(
                hints.keys().cloned().collect::<Vec<_>>(),
                row["hints"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
            );
        }
    }
    assert!(counts.iter().all(|&count| count > 50), "{counts:?}");
}
