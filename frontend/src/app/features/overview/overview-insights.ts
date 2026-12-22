import { ChangeGroupSummary } from '../../core/change-group.model';
import { formatCount } from '../../core/format';
import { incidentState, OutageSummary } from '../../core/outage.model';
import { typeLabel } from '../../shared/change-impact';

/**
 * What happened after one change, as the Overview tells it: the outage
 * detection's verdict when it has one, and otherwise why there is none.
 */
export type Outcome =
  | 'likely'
  | 'possible'
  | 'none'
  | 'watching'
  | 'unmonitored'
  | 'no_data'
  | 'unknown';

export interface ChangeOutcome {
  outcome: Outcome;
  /** Why a change was not watched, when it was not. */
  reason: string | null;
  /** For a flagged change: whether a site still shows the effect. */
  state: 'ongoing' | 'unresolved' | 'recovered' | null;
}

/** A change this young with no evaluation yet is still being set up, not unwatched. */
const SETUP_GRACE_MS = 15 * 60_000;

const NO_SITE = 'no site in its scope';
const BEFORE_DETECTION = 'made before outage detection was running';

/**
 * The outcome of one change. `outage` is its row in the detection's list;
 * `detection` is false when the list could not be read or does not apply (a
 * past instant), and then nothing is claimed. `detectionSince` is when the
 * detection evaluated its first change (null: none yet; undefined: unknown).
 */
export function outcomeOf(
  group: ChangeGroupSummary,
  outage: OutageSummary | undefined,
  detection: boolean,
  now = Date.now(),
  detectionSince?: string | null,
): ChangeOutcome {
  if (!detection) return { outcome: 'unknown', reason: null, state: null };
  if (outage) {
    if (outage.flagged === 'likely')
      return { outcome: 'likely', reason: null, state: incidentState(outage) };
    if (outage.flagged === 'possibly')
      return { outcome: 'possible', reason: null, state: incidentState(outage) };
    if (outage.grade === null) return { outcome: 'watching', reason: null, state: null };
    if (outage.grade === 'not_monitored')
      return { outcome: 'unmonitored', reason: outage.reason || NO_SITE, state: null };
    if (outage.grade === 'not_enough_data')
      return { outcome: 'no_data', reason: null, state: null };
    return { outcome: 'none', reason: null, state: null };
  }
  if (group.impact_validation === 'excluded')
    return {
      outcome: 'unmonitored',
      reason: group.impact_validation_reason || 'excluded from monitoring',
      state: null,
    };
  if (now - Date.parse(group.occurred_at) < SETUP_GRACE_MS)
    return { outcome: 'watching', reason: null, state: null };
  if (
    detectionSince === null ||
    (detectionSince !== undefined && Date.parse(group.occurred_at) < Date.parse(detectionSince))
  )
    return { outcome: 'unmonitored', reason: BEFORE_DETECTION, state: null };
  return { outcome: 'unmonitored', reason: NO_SITE, state: null };
}

export interface OutcomePill {
  label: string;
  pill: 'bad' | 'warn' | 'good' | 'run' | 'off';
}

const PILLS: Record<Exclude<Outcome, 'unknown'>, OutcomePill> = {
  likely: { label: 'Likely impact', pill: 'bad' },
  possible: { label: 'Possible impact', pill: 'warn' },
  none: { label: 'No impact', pill: 'good' },
  watching: { label: 'Watching', pill: 'run' },
  unmonitored: { label: 'Not monitored', pill: 'off' },
  no_data: { label: 'Not enough data', pill: 'off' },
};

/** The Outcome column's pill, or null when the outcome is unknown. */
export function outcomePill(result: ChangeOutcome): OutcomePill | null {
  if (result.outcome === 'unknown') return null;
  const pill = PILLS[result.outcome];
  return result.state ? { ...pill, label: `${pill.label} · ${result.state}` } : pill;
}

/** "Device profile" → "Device profiles", "Application policy" → "Application policies". */
export function pluralType(type: string): string {
  const label = typeLabel(type);
  if (/s$/i.test(label)) return label;
  if (/[^aeiou]y$/i.test(label)) return `${label.slice(0, -1)}ies`;
  return `${label}s`;
}

export interface Lane {
  /** The object type, or null for the lane that gathers the rest. */
  type: string | null;
  label: string;
  count: number;
}

/** The most lanes drawn; past it the least changed kinds go to "Other". */
const MAX_LANES = 6;

/**
 * The timeline's lanes, most changed kind of object first, and the lane each
 * change sits in: the highest ranked of its kinds.
 */
export function lanesOf(changes: ChangeGroupSummary[]): {
  lanes: Lane[];
  laneOf: Map<string, number>;
} {
  const counts = new Map<string, number>();
  for (const change of changes) {
    for (const type of new Set(change.object_types ?? [])) {
      counts.set(type, (counts.get(type) ?? 0) + 1);
    }
  }
  const ranked = [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || pluralType(a[0]).localeCompare(pluralType(b[0])))
    .map(([type]) => type);
  const untyped = changes.some((change) => !change.object_types?.length);
  const fits = ranked.length + (untyped ? 1 : 0) <= MAX_LANES;
  const named = fits ? ranked : ranked.slice(0, MAX_LANES - 1);
  const rank = new Map(named.map((type, index) => [type, index]));
  const other = named.length;
  const laneOf = new Map<string, number>();
  const tally = new Array<number>(named.length + 1).fill(0);
  for (const change of changes) {
    const lane = Math.min(
      other,
      ...(change.object_types ?? []).map((type) => rank.get(type) ?? other),
    );
    laneOf.set(change.id, lane);
    tally[lane]++;
  }
  const lanes: Lane[] = named.map((type, index) => ({
    type,
    label: pluralType(type),
    count: tally[index],
  }));
  if (tally[other]) lanes.push({ type: null, label: 'Other', count: tally[other] });
  return { lanes, laneOf };
}

export interface Ranked {
  key: string;
  label: string;
  note?: string;
  /** The object type, for a row that is an object. */
  type?: string;
  count: number;
  /** Bar length, as a percentage of the first row's. */
  share: number;
}

function ranking(entries: Map<string, Omit<Ranked, 'share'>>, limit: number): Ranked[] {
  const rows = [...entries.values()]
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, limit);
  const top = rows[0]?.count ?? 1;
  return rows.map((row) => ({ ...row, share: Math.round((row.count / top) * 100) }));
}

/** Who made the changes, most active first. */
export function whoChanged(changes: ChangeGroupSummary[], limit = 5): Ranked[] {
  const entries = new Map<string, Omit<Ranked, 'share'>>();
  for (const change of changes) {
    const actor = change.actor?.trim() || 'Unattributed';
    const key = actor.toLowerCase();
    const entry = entries.get(key) ?? { key, label: actor, count: 0 };
    entry.count++;
    entries.set(key, entry);
  }
  return ranking(entries, limit);
}

/** The objects changed most often. */
export function changedMost(changes: ChangeGroupSummary[], limit = 5): Ranked[] {
  const entries = new Map<string, Omit<Ranked, 'share'>>();
  for (const change of changes) {
    const seen = new Set<string>();
    for (const object of change.objects ?? []) {
      const key = object.logical_object_id;
      if (seen.has(key)) continue;
      seen.add(key);
      const entry = entries.get(key) ?? {
        key,
        label: object.object_name || 'Unnamed',
        note: typeLabel(object.object_type),
        type: object.object_type,
        count: 0,
      };
      entry.count++;
      entries.set(key, entry);
    }
  }
  return ranking(entries, limit);
}

/** The most common of a list of reasons, with how many more there are. */
export function commonReason(reasons: string[]): string {
  const counts = new Map<string, number>();
  for (const reason of reasons) counts.set(reason, (counts.get(reason) ?? 0) + 1);
  const [first] = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  if (!first) return '';
  const others = counts.size - 1;
  return others
    ? `${first[0]} (and ${formatCount(others)} other reason${others === 1 ? '' : 's'})`
    : first[0];
}
