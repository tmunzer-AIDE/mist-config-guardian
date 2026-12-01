import { MetricEvidence } from '../impact/site-impact.model';

/** Incidents and operational findings do not imply a measured metric decline. */
export function measuredDegradation(metrics: MetricEvidence[]): boolean {
  return metrics.some((m) => comparableMetric(m) && m.delta! <= -10);
}

function comparableMetric(m: MetricEvidence): boolean {
  return (
    m.selected !== false &&
    m.comparable !== false &&
    !['no_data', 'missing', 'error'].includes(m.baseline_state ?? '') &&
    !['no_data', 'missing', 'error'].includes(m.latest_state ?? '') &&
    typeof m.delta === 'number' &&
    Number.isFinite(m.delta)
  );
}
