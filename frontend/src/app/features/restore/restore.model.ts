import { MistLoginCredentials } from '../../core/auth.service';

export type RestoreCredential = string | { mist_login: MistLoginCredentials };

export type RestoreMode = 'exact' | 'non_destructive';
export type RestoreStatus =
  | 'planned'
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'compensation_available'
  | 'compensated'
  // Replaced by the prepared plan built from its fresh backup; never executed.
  | 'superseded';

export type RestoreActionKind = 'create' | 'update' | 'delete';
export type RestoreActionStatus = 'pending' | 'executing' | 'completed' | 'failed' | 'skipped';
export type RestoreActionReason = 'restore' | 'reference_rewrite';

export interface RestoreAction {
  logical_object_id: string;
  source_version_id: string;
  baseline_version_id?: string | null;
  order: number;
  action: RestoreActionKind;
  scope: string;
  object_type: string;
  object_name: string;
  current_mist_id: string;
  site_mist_id: string | null;
  configuration: Record<string, unknown>;
  depends_on: string[];
  status: RestoreActionStatus;
  resulting_mist_id: string | null;
  error: string | null;
  outcome_unknown?: boolean;
  reason?: RestoreActionReason;
}

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'invalidated';

export type ApprovalRule =
  | 'organization_scope'
  | 'exact_mode_deletes'
  | 'object_count_threshold'
  | 'sensitive_object_type';

/** One policy rule with the evidence that made this plan need a second pair of eyes. */
export interface TriggeredRule {
  rule: ApprovalRule;
  detail: string;
}

/**
 * A second-administrator review of a restore plan.
 *
 * The plan hash binds the decision to the exact action list that was reviewed:
 * re-planning invalidates an approval rather than silently reusing it.
 */
export interface ApprovalRequest {
  id: string;
  restore_operation_id: string;
  status: ApprovalStatus;
  triggered_rules: TriggeredRule[];
  requested_by_email: string;
  decided_by_email: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  expires_at: string | null;
  plan_hash: string;
  summary: string;
  object_count: number;
  delete_count: number;
  created_at: string;
}

export interface RestoreOperation {
  id: string;
  mode: RestoreMode;
  include_dependencies: boolean;
  /**
   * The versions the requester chose. Empty on operations planned before it
   * was recorded; such a plan cannot be rebuilt, so its mode is immutable.
   */
  requested_version_ids?: string[];
  baseline_snapshot_id?: string | null;
  prepared_until?: string | null;
  /** On a superseded draft: the prepared plan that replaced it. */
  superseded_by?: string | null;
  target_at: string;
  status: RestoreStatus;
  actions: RestoreAction[];
  warnings: string[];
  preflight_errors: string[];
  credential_actor: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  task_id: string | null;
  /** The order of the action a stopped run is halted at; null when no single action is. */
  failure_action_order?: number | null;
  /** Null when no policy rule asked for a second administrator. */
  approval?: ApprovalRequest | null;
  /** Policy needs a second administrator for this plan, whether or not anyone has asked yet. */
  approval_required?: boolean;
  compensation_available?: boolean;
}

export interface RestoreOperationPage {
  items: RestoreOperation[];
  total: number;
}

/** One restorable object version offered on step 1. */
export interface RestoreTarget {
  logical_object_id: string;
  version_id: string;
  name: string;
  object_type: string;
  scope: string;
  site_mist_id: string | null;
  site_name: string | null;
  version: number;
  observed_at: string;
}

export interface RestoreTargetTypeCount {
  type: string;
  count: number;
}

export interface RestoreTargetSite {
  id: string;
  name: string;
}

export interface RestoreTargetList {
  items: RestoreTarget[];
  total: number;
  /** Type vocabulary and counts for the TYPE row, faceted server-side. */
  types: RestoreTargetTypeCount[];
  /** Site vocabulary for the site select, faceted server-side. */
  sites: RestoreTargetSite[];
}

export type TargetScope = 'all' | 'org' | 'site';

/** Filters accepted by the restore targets endpoint. */
export interface RestoreTargetQuery {
  scope?: TargetScope;
  siteId?: string;
  objectType?: string;
  q?: string;
  skip?: number;
  limit?: number;
}

export type VerificationCheckStatus = 'ok' | 'failed' | 'skipped';

export interface VerificationCheck {
  label: string;
  status: VerificationCheckStatus;
  detail?: string | null;
}

export interface RestoreVerification {
  verified: boolean;
  checks: VerificationCheck[];
  post_snapshot_id: string | null;
  monitoring_session_ids: string[];
}

/** True while the worker still owns the operation, so the page must keep polling. */
export function isRestoreInFlight(status: RestoreStatus): boolean {
  return status === 'queued' || status === 'running';
}

/** True when the operation failed in a way compensation can reverse. */
export function offersCompensation(operation: RestoreOperation): boolean {
  return operation.compensation_available === true || operation.status === 'compensation_available';
}

/**
 * The plan's actions in dependency order.
 *
 * The list is sorted rather than trusted in array order, and an operation that
 * arrives without one reads as an empty plan instead of breaking the page.
 */
export function orderedActions(operation: RestoreOperation): RestoreAction[] {
  return [...(operation.actions ?? [])].sort((left, right) => left.order - right.order);
}

const APPROVAL_RULE_LABELS: Record<ApprovalRule, string> = {
  organization_scope: 'Organization-scoped objects',
  exact_mode_deletes: 'Exact mode deletes objects',
  object_count_threshold: 'Object count above the threshold',
  sensitive_object_type: 'Sensitive object type',
};

export function approvalRuleLabel(rule: ApprovalRule): string {
  return APPROVAL_RULE_LABELS[rule] ?? rule;
}

/** Missing or invalid expiry timestamps require a new backup. */
export function hasValidPreparedCredential(operation: RestoreOperation, now = Date.now()): boolean {
  return (
    !!operation.baseline_snapshot_id &&
    !!operation.prepared_until &&
    Date.parse(operation.prepared_until) > now
  );
}

// ------------------------------------------------------------------ dependency-aware restore (bundles)

export type BundleGroup = 'required' | 'recommended' | 'optional' | 'not_restorable';

/** Why an object is in a restore: the server names the object it follows from by id. */
export type BundleWhy =
  | { kind: 'target' }
  | { kind: 'child_of'; parent: string }
  | { kind: 'required_by'; by: string; path: string }
  | { kind: 'changed_since'; by: string; path: string }
  | { kind: 'assigned_at_deletion'; to: string; path: string };

export interface BundleItem {
  logical_object_id: string;
  scope: string;
  object_type: string;
  name: string;
  site_mist_id: string | null;
  group: BundleGroup;
  selected_by_default: boolean;
  selected: boolean;
  /** Null when the object already matches what it held at the instant. */
  action: RestoreActionKind | null;
  source_version_id: string;
  why: BundleWhy;
  notes: string[];
}

export interface BundleSideContent {
  logical_object_id: string;
  name: string | null;
  slot: string;
  content_type: string;
  size: number;
  captured_at: string;
  selected: boolean;
}

export interface SecretNeeded {
  logical_object_id: string;
  name: string;
  path: string;
}

/** `POST .../restores/bundles/preview`: what restoring one object at one instant takes with it. */
export interface BundlePreview {
  target: string;
  instant: string;
  groups: Record<BundleGroup, BundleItem[]>;
  side_content: BundleSideContent[];
  notes: string[];
  actions: RestoreAction[];
  warnings: string[];
  preflight_errors: string[];
  secrets_needed: SecretNeeded[];
  secrets_typed: { logical_object_id: string; path: string }[];
  approval_required: boolean;
}

/** What the administrator asked for: one object, an instant, and their changes to the default ticks. */
export interface BundleRequest {
  logical_object_id: string;
  at?: string | null;
  include?: string[];
  exclude?: string[];
  secrets?: { logical_object_id: string; path: string; value: string }[];
  exclude_side_content?: { logical_object_id: string; slot: string }[];
}

/** The bundle a dependency-aware plan came from, as the operation reads show it. */
export interface OperationBundle {
  logical_object_id: string;
  at: string | null;
  instant: string;
  include: string[];
  exclude: string[];
  items: BundleItem[];
  notes: string[];
}

export interface BundleOperation extends RestoreOperation {
  bundle?: OperationBundle;
}

/** Roles Mist names as able to write (the backend's `WRITE_ROLES`). */
const WRITE_ROLES = new Set(['admin', 'super_admin', 'write']);

/** Whether the organization's stored token can write, so a restore may use it when the admin types nothing. */
export function storedTokenCanWrite(
  organization: {
    service_token_set: boolean;
    discovered_privileges: string[];
    status?: string;
  } | null,
): boolean {
  if (!organization?.service_token_set) return false;
  return organization.discovered_privileges.some((privilege) => WRITE_ROLES.has(privilege));
}

/** `8 creates · 7 updates · 0 deletes`, from the actions a plan holds. */
export function actionCounts(actions: RestoreAction[]): {
  create: number;
  update: number;
  delete: number;
} {
  const counts = { create: 0, update: 0, delete: 0 };
  for (const action of actions) counts[action.action] += 1;
  return counts;
}

/** A plan's identity for comparing a prepared plan with the one reviewed: which object, which write. */
export function planSignature(actions: RestoreAction[]): string {
  return [...actions]
    .map((action) => `${action.logical_object_id}:${action.action}`)
    .sort()
    .join('|');
}

/** The pill a restore shows in the log and on its page. */
export function restorePill(operation: RestoreOperation): { label: string; tone: string } {
  switch (operation.status) {
    case 'planned': {
      const approval = operation.approval;
      if (operation.approval_required && approval?.status === 'pending') {
        return { label: 'Waiting for approval', tone: 'p-amber' };
      }
      if (operation.approval_required && approval?.status === 'rejected') {
        return { label: 'Rejected', tone: 'p-red' };
      }
      if (approval?.status === 'approved') return { label: 'Approved, not run', tone: 'p-blue' };
      return { label: 'Planned, not run', tone: 'p-unknown' };
    }
    case 'queued':
      return { label: 'Queued', tone: 'p-blue' };
    case 'running':
      return { label: 'Running', tone: 'p-blue' };
    case 'completed':
      return { label: 'Restored', tone: 'p-good' };
    case 'failed':
      return { label: 'Failed', tone: 'p-red' };
    case 'compensation_available':
      return { label: 'Stopped part way', tone: 'p-red' };
    case 'compensated':
      return { label: 'Undone', tone: 'p-amber' };
    case 'superseded':
      return { label: 'Replaced by a newer plan', tone: 'p-unknown' };
    default:
      return { label: String(operation.status).replace(/_/g, ' '), tone: 'p-unknown' };
  }
}

/** What a restore is about, in words: its target, else its first action. */
export function restoreSubject(
  operation: BundleOperation,
  typeLabel: (type: string) => string,
): string {
  const target = operation.bundle?.items.find((item) => item.why.kind === 'target');
  const actions = orderedActions(operation);
  const subject = target
    ? { type: target.object_type, name: target.name }
    : actions[0]
      ? { type: actions[0].object_type, name: actions[0].object_name }
      : null;
  if (!subject) return 'Empty restore';
  const others = (
    target
      ? actions.filter((a) => a.logical_object_id !== target.logical_object_id)
      : actions.slice(1)
  ).length;
  const base = `${typeLabel(subject.type)} “${subject.name}”`;
  return others > 0 ? `${base} and ${others} more` : base;
}
