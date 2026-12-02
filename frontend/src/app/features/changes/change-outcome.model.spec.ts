import { MetricEvidence } from '../impact/site-impact.model';
import { measuredDegradation } from './change-outcome.model';

function metric(overrides: Partial<MetricEvidence> = {}): MetricEvidence {
  return { name: 'successful_connect', baseline: 98, latest: 80, delta: -18, ...overrides };
}

describe('measuredDegradation', () => {
  it('reports a drop of at least 10 points in a comparable metric', () => {
    expect(measuredDegradation([metric()])).toBe(true);
    expect(measuredDegradation([metric({ delta: -9 })])).toBe(false);
  });

  it('ignores metrics that cannot be compared', () => {
    expect(measuredDegradation([metric({ comparable: false })])).toBe(false);
    expect(measuredDegradation([metric({ selected: false })])).toBe(false);
    expect(measuredDegradation([metric({ baseline_state: 'no_data' })])).toBe(false);
    expect(measuredDegradation([metric({ latest_state: 'error' })])).toBe(false);
    expect(measuredDegradation([metric({ delta: null })])).toBe(false);
  });
});
