//! One module per Python model file. Field order follows the Python models, so documents encode in the same order.

pub mod alert;
pub mod api_token;
pub mod application;
pub mod approval;
pub mod challenge;
pub mod freeze;
pub mod git_mirror;
pub mod guardian;
pub mod monitoring;
pub mod notification;
pub mod organization;
pub mod outage;
pub mod policy;
pub mod restore;
pub mod session;
pub mod side_content;
pub mod snapshot;
pub mod user;
pub mod webhook;

/// The 24 collections, in the order Python initializes them.
pub const COLLECTIONS: [&str; 24] = [
    "ai_request_audits",
    "application_configuration",
    "organizations",
    "users",
    "user_sessions",
    "webauthn_credentials",
    "webauthn_challenges",
    "pending_totp_enrollments",
    "login_challenges",
    "throttle_buckets",
    "logical_objects",
    "object_incarnations",
    "object_versions",
    "snapshot_manifests",
    "webhook_receipts",
    "audit_change_groups",
    "restore_operations",
    "restore_operation_state",
    "restore_leases",
    "restore_approvals",
    "monitoring_sessions",
    "guardian_investigations",
    "guardian_runs",
    "notifications",
];

/// The collections only this backend writes, which Python neither creates nor reads.
pub const RUST_COLLECTIONS: [&str; 13] = [
    "organization_diagnostics",
    "side_content_blobs",
    "side_content_captures",
    "outage_evaluations",
    "outage_feedback",
    "alert_channels",
    "alert_deliveries",
    "api_tokens",
    "git_mirrors",
    "git_mirror_files",
    "policy_findings",
    "policy_states",
    "freeze_windows",
];
