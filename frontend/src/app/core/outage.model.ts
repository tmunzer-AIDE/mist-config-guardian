/**
 * The outage detection read model (Rust backend, `/outages`).
 *
 * One row is one change, graded by the most alarming verdict among the sites
 * it reached. A change flagged `likely` or `possibly` is an incident: `ongoing`
 * while a site still shows the effect, `recovered` once every check cleared.
 */

export type OutageGrade =
  | 'likely'
  | 'possibly'
  | 'expected_effect'
  | 'unrelated'
  | 'no_impact'
  | 'not_enough_data'
  | 'not_monitored';

export type OutageState = 'ongoing' | 'recovered';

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

export interface OutagePage {
  items: OutageSummary[];
  total: number;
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
  devices: number;
}

export interface OutageDetail extends OutageSummary {
  message: string | null;
  site_details: OutageSite[];
  overlapping_change_group_ids: string[];
}

/** Whether a row is an incident: flagged likely or possibly, now or earlier. */
export function isIncident(outage: Pick<OutageSummary, 'state'> | null | undefined): boolean {
  return outage?.state === 'ongoing' || outage?.state === 'recovered';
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
