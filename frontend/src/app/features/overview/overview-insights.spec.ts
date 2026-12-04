import { outage, summary } from '../changes/change-fixtures.testing';
import {
  changedMost,
  commonReason,
  lanesOf,
  outcomeOf,
  outcomePill,
  pluralType,
  whoChanged,
} from './overview-insights';

const NOW = Date.parse('2026-09-08T09:00:00Z');

function change(id: string, types: string[], overrides = {}) {
  return summary(id, '2026-09-08T06:00:00Z', 'none', { object_types: types, ...overrides });
}

describe('overview insights', () => {
  it('tells a change outcome from the detection, and why it was not watched', () => {
    const group = change('cg1', ['wlans']);
    expect(outcomeOf(group, outage('cg1'), true, NOW)).toEqual({
      outcome: 'likely',
      reason: null,
      state: 'ongoing',
    });
    expect(
      outcomeOf(group, outage('cg1', { flagged: 'possibly', state: 'recovered' }), true, NOW)
        .outcome,
    ).toBe('possible');
    expect(
      outcomeOf(group, outage('cg1', { flagged: null, grade: 'no_impact' }), true, NOW).outcome,
    ).toBe('none');
    expect(outcomeOf(group, outage('cg1', { flagged: null, grade: null }), true, NOW).outcome).toBe(
      'watching',
    );
    expect(
      outcomeOf(
        group,
        outage('cg1', { flagged: null, grade: 'not_monitored', reason: 'no device in scope' }),
        true,
        NOW,
      ),
    ).toEqual({ outcome: 'unmonitored', reason: 'no device in scope', state: null });
    // No evaluation: excluded changes say why, young ones are still being set up.
    expect(
      outcomeOf(
        change('cg2', [], {
          impact_validation: 'excluded',
          impact_validation_reason: 'Webhook change',
        }),
        undefined,
        true,
        NOW,
      ),
    ).toEqual({ outcome: 'unmonitored', reason: 'Webhook change', state: null });
    expect(
      outcomeOf(change('cg3', [], { occurred_at: '2026-09-08T08:55:00Z' }), undefined, true, NOW)
        .outcome,
    ).toBe('watching');
    expect(outcomeOf(group, undefined, true, NOW).reason).toBe('no site in its scope');
    // A change older than the detection's first evaluation was never looked at.
    const before = 'made before outage detection was running';
    expect(outcomeOf(group, undefined, true, NOW, '2026-09-08T07:00:00Z').reason).toBe(before);
    expect(outcomeOf(group, undefined, true, NOW, null).reason).toBe(before);
    expect(outcomeOf(group, undefined, true, NOW, '2026-09-08T05:00:00Z').reason).toBe(
      'no site in its scope',
    );
    // Without the detection nothing is claimed.
    expect(outcomeOf(group, outage('cg1'), false, NOW).outcome).toBe('unknown');
  });

  it('words outcomes as pills', () => {
    expect(outcomePill({ outcome: 'likely', reason: null, state: 'ongoing' })).toEqual({
      label: 'Likely impact · ongoing',
      pill: 'p-red',
    });
    expect(outcomePill({ outcome: 'none', reason: null, state: null })?.label).toBe('No impact');
    expect(outcomePill({ outcome: 'unknown', reason: null, state: null })).toBeNull();
  });

  it('names lanes in the plural', () => {
    expect(pluralType('deviceprofiles')).toBe('Device profiles');
    expect(pluralType('servicepolicies')).toBe('Application policies');
    expect(pluralType('setting')).toBe('Settings');
    expect(pluralType('wlans')).toBe('WLANs');
  });

  it('draws the most changed kinds as lanes and gathers the rest in Other', () => {
    const changes = [
      change('a', ['wlans']),
      change('b', ['wlans', 'networks']),
      change('c', ['networks']),
      change('d', ['sites']),
    ];
    const few = lanesOf(changes);
    expect(few.lanes.map((lane) => [lane.label, lane.count])).toEqual([
      ['Networks', 2],
      ['WLANs', 1],
      ['Sites', 1],
    ]);
    // A change sits in the lane of its most changed kind (ties go by name).
    expect(few.laneOf.get('b')).toBe(0);

    const many = lanesOf(
      ['a', 'b', 'c', 'd', 'e', 'f', 'g']
        .map((type, i) => change(`c${i}`, [`type${type}`], { occurred_at: '2026-09-08T06:00:00Z' }))
        .concat([change('x', ['typea']), change('y', [])]),
    );
    expect(many.lanes.map((lane) => lane.label)).toEqual([
      'typeas',
      'typebs',
      'typecs',
      'typeds',
      'typees',
      'Other',
    ]);
    expect(many.lanes[0].count).toBe(2);
    expect(many.lanes[5].count).toBe(3);
    expect(many.laneOf.get('y')).toBe(5);
  });

  it('ranks who changed and what changed most', () => {
    const object = (id: string, name: string) => ({
      logical_object_id: id,
      object_type: 'wlans',
      object_name: name,
    });
    const changes = [
      change('a', ['wlans'], { actor: 'Sam', objects: [object('o1', 'Corp')] }),
      change('b', ['wlans'], {
        actor: 'sam',
        objects: [object('o1', 'Corp'), object('o2', 'Guest')],
      }),
      change('c', ['wlans'], { actor: null, objects: [object('o1', 'Corp')] }),
    ];
    expect(whoChanged(changes)).toEqual([
      { key: 'sam', label: 'Sam', count: 2, share: 100 },
      { key: 'unattributed', label: 'Unattributed', count: 1, share: 50 },
    ]);
    expect(changedMost(changes).map((row) => [row.label, row.note, row.count, row.share])).toEqual([
      ['Corp', 'WLAN', 3, 100],
      ['Guest', 'WLAN', 1, 33],
    ]);
  });

  it('gives the most common reason first', () => {
    expect(commonReason(['a', 'b', 'a'])).toBe('a (and 1 other reason)');
    expect(commonReason(['a'])).toBe('a');
    expect(commonReason([])).toBe('');
  });
});
