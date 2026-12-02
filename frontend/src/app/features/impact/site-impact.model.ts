export type Health = 'ok' | 'warning' | 'error' | 'critical' | 'unknown';
export type EvidenceState =
  | 'measured'
  | 'no_data'
  | 'pending'
  | 'missing'
  | 'error'
  | 'unsupported'
  | 'disabled';
export interface MetricEvidence {
  name: string;
  baseline: number | null;
  latest: number | null;
  delta: number | null;
  baseline_state?: EvidenceState;
  latest_state?: EvidenceState;
  baseline_error?: string | null;
  latest_error?: string | null;
  comparable?: boolean;
  selected?: boolean;
}
export function evidenceValue(value: number | null, state?: EvidenceState): string {
  if (value !== null && value !== undefined && (!state || state === 'measured')) return `${value}%`;
  return {
    measured: 'Missing value',
    no_data: 'No sampled traffic',
    pending: 'Pending',
    missing: 'Missing evidence',
    error: 'Collection failed',
    unsupported: 'Unsupported',
    disabled: 'Disabled',
  }[state ?? 'missing'];
}
export interface DeviceImpact {
  device_id: string;
  device_name: string;
  session_id: string;
  severity: Health;
  config_state: 'pending' | 'applied' | 'rolled_back' | 'unknown';
  detected_at: string | null;
  snapshot_at: string | null;
  configured_at: string | null;
  monitoring_started_at: string | null;
  monitoring_ends_at: string | null;
  completed_at: string | null;
  monitoring_state: 'not_started' | 'monitoring' | 'completed' | 'stalled' | 'aborted' | 'unknown';
  progress: number;
  observation_count: number;
  headline: string;
  shared_window: boolean;
  metrics: MetricEvidence[];
  evidence_coverage?: 'complete' | 'partial' | 'insufficient' | 'not_applicable';
  assessment_source?: 'stored' | 'legacy' | 'historical';
  collection_errors: string[];
}
