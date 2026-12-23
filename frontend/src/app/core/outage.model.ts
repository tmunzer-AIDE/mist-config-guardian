/**
 * The outage detection read model (Rust backend, `/outages`).
 *
 * One row is one change, graded by the most alarming verdict among the sites
 * it reached. A change flagged `likely` or `possibly` is an incident: `ongoing`
 * while a site still shows the effect, `unresolved` when checks ended without
 * clear evidence, and `recovered` once all affected sites cleared. `withdrawn`
 * is a flag the detection took back: what raised it is not held against the
 * change, so the change is no longer flagged.
 */

export type OutageGrade =
  | 'likely'
  | 'possibly'
  | 'expected_effect'
  | 'unrelated'
  | 'no_impact'
  | 'not_enough_data'
  | 'not_monitored';

export type OutageState = 'ongoing' | 'unresolved' | 'recovered' | 'withdrawn';

/** The states of a change that is flagged. */
export type IncidentState = Exclude<OutageState, 'withdrawn'>;

/** A flagged change's state; a withdrawn flag is no incident. */
export function incidentState(outage: { state: OutageState | null }): IncidentState | null {
  return outage.state === 'withdrawn' ? null : outage.state;
}

export interface OutageFeedbackCounts {
  related: number;
  not_related: number;
  mine: 'related' | 'not_related' | null;
}

export interface OutageSummary {
  change_group_id: string;
  audit_id: string;
  actor: string | null;
  occurred_at: string;
  summary: string | null;
  objects: { object_type: string; object_name: string }[];
  grade: OutageGrade | null;
  flagged: OutageGrade | null;
  state: OutageState | null;
  since: string | null;
  status: 'active' | 'final';
  sites: number;
  affected_sites: number;
  devices: number;
  reason: string | null;
  feedback: OutageFeedbackCounts;
}

/** Answers given over the list's window, per grade the change had when answered. */
export type OutageFeedbackSummary = Record<string, { related: number; not_related: number }>;

export interface ImpactQuality {
  flagged: number;
  confirmed: number;
  unrelated: number;
  disputed: number;
  unresolved: number;
}

export interface OutagePage {
  quality?: ImpactQuality;
  items: OutageSummary[];
  total: number;
  feedback?: OutageFeedbackSummary;
  /** When the detection evaluated its first change, null before it has; older changes were never looked at. */
  detection_since?: string | null;
}

/** A device the change reached at a site. */
export interface OutageDevice {
  device_type: string;
  device_mac: string;
}

export type OutageTestOutcome = 'passed' | 'failed' | 'not_measured';

/** One watched SLE metric, compared over equal windows before and after the push. */
export interface OutageSignal {
  metric: string;
  effect: string | null;
  grade: OutageGrade;
  /** Degraded share of samples (0 to 1), when both windows were read. */
  before: number | null;
  after: number | null;
  classifier: string | null;
  degraded_since: string | null;
  /** Why the signal could not be read at the latest check; absent from older answers. */
  error?: string | null;
  tests: { test: string; outcome: OutageTestOutcome }[];
}

/** One item of the change's scope at a site: what it can affect, and the object it came from. */
export interface OutageScopeItem {
  effect: string;
  families?: string[];
  ssid?: string | null;
  ports?: string[];
  /** The changed ports the administrator disabled. */
  disabled_ports?: string[];
  port_profiles?: string[];
  /** The change reaches every port of the switches, not only those listed. */
  all_ports?: boolean;
  /** MACs of the devices the item is limited to; absent when it reaches every device pushed to. */
  devices?: string[];
  bands?: string[];
  expected?: string | null;
  confidence?: string;
  paths?: string[];
  object: { logical_object_id: string; object_type: string; object_name: string } | null;
}

export function unresolvedSite(site: OutageSite): boolean {
  return site.status === 'final' && !!site.flagged && !site.recovered_at &&
    (site.last_error != null || (site.grade !== 'likely' && site.grade !== 'possibly'));
}

export interface OutageSite {
  site_id: string;
  site_name: string;
  status: string;
  checks: number;
  pushed_at: string | null;
  next_check_at: string | null;
  last_error: string | null;
  grade: OutageGrade | null;
  flagged: OutageGrade | null;
  flagged_at: string | null;
  recovered_at: string | null;
  onset: string | null;
  reason: string | null;
  overlapping: boolean;
  devices: OutageDevice[];
  scope: OutageScopeItem[];
  signals: OutageSignal[];
  /** The grade of a flag that was taken back, when none stands in its place. */
  withdrawn?: OutageGrade | null;
  withdrawn_at?: string | null;
  /** Device events held against the change. */
  device_evidence: OutageDeviceEvent[];
  /** Device events the change's scope watches that are not held against it, each with the reason. */
  discounted_evidence?: OutageDeviceEvent[];
  client_evidence: { effect: string | null; kind: string; before: number; after: number }[];
  expected: { effect: string | null; expected: string | null; ssid: string | null }[];
}

export interface OutageDeviceEvent {
  event_type: string;
  device_mac: string;
  /** The device's name as its event gave it; absent from older answers. */
  device_name?: string | null;
  /** The port the event names, for a port event; absent from older answers. */
  port?: string | null;
  at: string;
  /** When the device reported the matching recovery, such as the port coming back up. */
  ended_at?: string | null;
  /** How the event is tied to the change; absent on evidence stored before the tie was kept. */
  rule?: 'changed_port' | 'received_push' | 'any_port' | null;
  /** Why the event is not held against the change. */
  discount?: 'already_happening' | 'port_not_changed' | null;
  /** The changed object, effect and changed paths the event is read against. */
  object?: { logical_object_id: string; object_type: string; object_name: string } | null;
  effect?: string | null;
  paths?: string[] | null;
}

export interface OutageFeedbackEntry {
  user_id: string;
  display_name: string | null;
  email: string | null;
  verdict: 'related' | 'not_related';
  grade: string | null;
  note: string | null;
  updated_at: string;
}

export interface OutageDetail extends OutageSummary {
  message: string | null;
  site_details: OutageSite[];
  overlapping_change_group_ids: string[];
  feedback_entries: OutageFeedbackEntry[];
}

/** How the outage detection's grades read at one site. */
export const GRADE_LABELS: Record<OutageGrade, string> = {
  likely: 'Likely caused an outage',
  possibly: 'Possibly caused an outage',
  expected_effect: 'Expected effect',
  unrelated: 'Effect not related',
  no_impact: 'No impact detected',
  not_enough_data: 'Not enough data',
  not_monitored: 'Not monitored',
};

/** Whether the people who answered mostly said the change did not cause it. */
export function dismissed(outage: Pick<OutageSummary, 'feedback'>): boolean {
  return outage.feedback.not_related > outage.feedback.related;
}

/** A heading for a flagged change from the objects it changed: "Network template · Campus access". */
export function outageTitle(
  outage: Pick<OutageSummary, 'objects'>,
  label: (type: string) => string = (t) => t,
): string {
  const [first, ...rest] = outage.objects;
  if (!first) return 'Configuration change';
  const name = `${label(first.object_type)} · ${first.object_name}`;
  return rest.length ? `${name} · ${rest.length + 1} objects` : name;
}
