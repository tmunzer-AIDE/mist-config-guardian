import { dismissed, GRADE_LABELS, OutageGrade, OutageSummary } from '../../core/outage.model';

/** Mist's SLE metric names, as people read them. */
const METRICS: Record<string, string> = {
  'successful-connect': 'Successful connects',
  'failed-to-connect': 'Failed connects',
  'time-to-connect': 'Time to connect',
  coverage: 'Coverage',
  capacity: 'Capacity',
  roaming: 'Roaming',
  throughput: 'Throughput',
  'ap-health': 'AP health',
  'ap-availability': 'AP uptime',
  'switch-health': 'Switch health',
  'switch-stc': 'Successful wired connects',
  'switch-stc-new': 'Successful wired connects',
  'switch-throughput': 'Switch throughput',
  'gateway-health': 'Gateway health',
  'wan-link-health': 'WAN link health',
  'application-health': 'Application health',
};

/** What a scope item says the change can affect. */
const EFFECTS: Record<string, string> = {
  wlan_access: 'WLAN access',
  wlan_network: 'WLAN addressing and name resolution',
  wlan_removed: 'WLAN removed, disabled or renamed',
  wlan_added: 'New WLAN',
  radio: 'Radio settings',
  switch_ports: 'Switch ports',
  routing: 'Routing',
  wan: 'WAN and tunnels',
  assignment: 'Template assignment',
  unmapped: 'Pushed to devices',
};

/** Each test a signal goes through, worded as the claim it checks. */
const TESTS: Record<string, string> = {
  enough_traffic: 'Enough traffic before and after to compare',
  magnitude: 'A rise of at least 5 points',
  normal_band: 'Outside the usual range for these hours',
  persistence: 'Still degraded at the next check',
  onset: 'Started within 15 minutes of the push',
  not_pre_existing: 'Not already degraded before the push',
  control_group: 'Devices or WLANs the change did not reach stayed healthy',
  classifier_match: 'Failing for a reason the change can explain',
  exclusivity: 'No other change at the site meanwhile',
};

const CLIENT_KINDS: Record<string, string> = {
  auth_failures: 'Authentication failures',
  dhcp_failures: 'DHCP failures',
  dns_failures: 'DNS failures',
};

function readable(value: string): string {
  const text = value.replace(/[-_]/g, ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** How a device event is tied to the change, as a clause after the changed object. */
const RULES: Record<string, string> = {
  changed_port: 'a port this change set',
  received_push: 'a device that received this change',
  any_port: 'a port this change did not set',
};

const DISCOUNTS: Record<string, string> = {
  port_not_changed: 'Not on a port this change set',
  already_happening: 'Already happening before the change',
};

export function ruleLabel(rule: string | null | undefined): string {
  return rule ? (RULES[rule] ?? readable(rule)) : '';
}

export function discountLabel(discount: string | null | undefined): string {
  return discount ? (DISCOUNTS[discount] ?? readable(discount)) : '';
}

export function metricLabel(metric: string): string {
  return METRICS[metric] ?? readable(metric);
}

export function effectLabel(effect: string | null | undefined): string {
  return effect ? (EFFECTS[effect] ?? readable(effect)) : '';
}

export function testLabel(test: string): string {
  return TESTS[test] ?? readable(test);
}

export function clientKindLabel(kind: string): string {
  return CLIENT_KINDS[kind] ?? readable(kind);
}

/** A degraded share of samples: 0.021 → "2.1%". */
export function percent(rate: number | null): string {
  return rate === null ? '–' : `${(rate * 100).toFixed(1)}%`;
}

/** How sure the detection is that the change caused it. */
export function confidence(grade: OutageGrade | null): string {
  if (grade === 'likely') return 'High';
  if (grade === 'possibly') return 'Medium';
  return '–';
}

/** Never call a change recovered if it was never flagged. */
export function statusPill(outage: OutageSummary): {
  label: string;
  pill: string;
} {
  if (!outage.flagged) {
    if (outage.state === 'withdrawn') return { label: 'Flag withdrawn', pill: 'off' };
    if (!outage.grade) {
      return outage.status === 'active'
        ? { label: 'Watching', pill: 'run' }
        : { label: 'Not evaluated', pill: 'off' };
    }
    return {
      label: outage.grade === 'no_impact' ? 'No impact' : GRADE_LABELS[outage.grade],
      pill: outage.grade === 'no_impact' ? 'good' : 'off',
    };
  }
  if (dismissed(outage)) return { label: 'Not related', pill: 'off' };
  if (outage.state === 'ongoing') return { label: 'Ongoing', pill: 'bad' };
  if (outage.state === 'unresolved') return { label: 'Unresolved', pill: 'warn' };
  if (outage.state === 'recovered') return { label: 'Recovered', pill: 'warn' };
  return { label: 'Unknown', pill: 'off' };
}
