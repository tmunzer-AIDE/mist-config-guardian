import {
  ChangeGroupDetail,
  ChangeGroupSummary,
  ImpactSeverity,
} from '../../core/change-group.model';
import { OutageSummary } from '../../core/outage.model';

/** Test data shared by the Overview, Changes and change detail specs. */
export function summary(
  id: string,
  occurredAt: string,
  severity: ImpactSeverity = 'none',
  overrides: Partial<ChangeGroupSummary> = {},
): ChangeGroupSummary {
  return {
    id,
    audit_id: `9f2a0000-0000-0000-0000-0000000000${id.slice(-2)}`,
    actor: 'j.mercer',
    source: 'webhook',
    occurred_at: occurredAt,
    title: `Change ${id}`,
    summary: 'Summary line',
    object_count: 1,
    device_count: 6,
    affected_site_ids: ['site-1'],
    devices_label: '6 APs · Seattle-DC',
    impact_severity: severity,
    recovery_state: severity === 'critical' ? 'unrecovered' : 'completed',
    impact_label: severity === 'critical' ? 'CRITICAL −29' : 'NO IMPACT',
    degraded_metrics: [],
    metrics: [],
    monitoring_session_ids: [],
    is_mine: false,
    ...overrides,
  };
}

export function detail(
  base: ChangeGroupSummary,
  overrides: Partial<ChangeGroupDetail> = {},
): ChangeGroupDetail {
  return {
    ...base,
    message: null,
    method: 'Mist portal',
    baseline_confidence: 'high',
    deterministic_assessment: null,
    evidence: [],
    changed_objects: [
      {
        logical_object_id: 'obj-1',
        object_type: 'wlans',
        object_name: 'NW-Corp',
        scope: 'org',
        site_mist_id: null,
        event: 'updated',
        before_version_id: 'v14',
        after_version_id: 'v15',
        before_version: 14,
        after_version: 15,
        changed_fields: ['vlan_id'],
      },
    ],
    affected_devices: [],
    competing_change_group_ids: [],
    site_impacts: [],
    ...overrides,
  };
}

export function outage(
  changeGroupId: string,
  overrides: Partial<OutageSummary> = {},
): OutageSummary {
  return {
    change_group_id: changeGroupId,
    audit_id: 'audit-1',
    actor: 'j.mercer',
    occurred_at: '2026-09-07T09:12:00Z',
    summary: null,
    objects: [{ object_type: 'networktemplates', object_name: 'Campus access' }],
    grade: 'likely',
    flagged: 'likely',
    state: 'ongoing',
    since: '2026-09-07T09:13:00Z',
    status: 'active',
    sites: 4,
    affected_sites: 1,
    devices: 12,
    reason: 'AP disconnected on 3 devices after the push.',
    feedback: { related: 0, not_related: 0, mine: null },
    ...overrides,
  };
}
