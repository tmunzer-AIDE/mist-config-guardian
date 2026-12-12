import { ChangeGroupSummary } from '../core/change-group.model';
import { OutageSummary } from '../core/outage.model';

/** What the Impact column says about one change, and how it looks. */
export interface ImpactBadge {
  label: string;
  /** A Homelab pill class, or null for plain muted text. */
  pill: 'bad' | 'warn' | 'run' | 'good' | 'off' | null;
  incident: boolean;
}

/**
 * One wording for a change's impact, used by the Overview, the Changes list and
 * the change detail. The outage detection's verdict wins when it has one: it is
 * the newer, per-change judgement. Otherwise the change summary's own
 * monitoring result speaks, and a past instant says nothing.
 */
export function impactBadge(group: ChangeGroupSummary, outage?: OutageSummary | null): ImpactBadge {
  if (outage?.state === 'ongoing')
    return { label: 'Impact · ongoing', pill: 'bad', incident: true };
  if (outage?.state === 'unresolved')
    return { label: 'Impact · unresolved', pill: 'warn', incident: true };
  if (outage?.state === 'recovered')
    return { label: 'Impact · recovered', pill: 'warn', incident: true };
  if (group.impact_known === false)
    return { label: 'Not shown for a past instant', pill: null, incident: false };
  if (group.recovery_state === 'monitoring')
    return { label: 'Monitoring', pill: 'run', incident: false };
  if (group.recovery_state === 'recovered')
    return { label: 'Recovered', pill: 'warn', incident: false };
  // `CRITICAL −29`: the severity and the worst metric movement.
  const delta = group.impact_label.split(' ').slice(1).join(' ');
  const suffix = delta ? ` · ${delta}` : '';
  if (group.impact_severity === 'critical')
    return { label: `Critical impact${suffix}`, pill: 'bad', incident: false };
  if (group.impact_severity === 'warning')
    return { label: `Warning${suffix}`, pill: 'warn', incident: false };
  if (group.impact_validation === 'excluded')
    return { label: 'Not monitored', pill: null, incident: false };
  if (group.impact_severity === 'info')
    return { label: 'Not enough data', pill: null, incident: false };
  return { label: 'No impact detected', pill: null, incident: false };
}

/** The device column as a phrase: "6 APs · Seattle-DC", or "Organization-wide". */
export function appliesTo(devicesLabel: string): string {
  if (!devicesLabel || devicesLabel === 'org-wide') return 'Organization-wide';
  return devicesLabel.replace(/ · org-wide$/, ' · organization-wide');
}

/** "NO IMPACT OBSERVED" → "No impact observed": the API words some labels in capitals. */
export function sentence(value: string | null | undefined): string {
  if (!value) return '';
  if (value !== value.toUpperCase()) return value;
  const lower = value.toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

const TYPE_LABELS: Record<string, string> = {
  wlans: 'WLAN',
  templates: 'WLAN template',
  networktemplates: 'Network template',
  rftemplates: 'RF template',
  gatewaytemplates: 'Gateway template',
  sitetemplates: 'Site template',
  sites: 'Site',
  sitegroups: 'Site group',
  setting: 'Settings',
  wxrules: 'WxLAN rule',
  wxtags: 'WxLAN tag',
  devices: 'Device',
  deviceprofiles: 'Device profile',
  maps: 'Floor plan',
  networks: 'Network',
  services: 'Application',
  servicepolicies: 'Application policy',
  vpns: 'VPN',
  nactags: 'NAC label',
  nacrules: 'NAC rule',
  psks: 'Personal PSK',
  webhooks: 'Webhook',
};

/** A Mist object type in words: `networktemplates` → "Network template". */
export function typeLabel(type: string): string {
  return TYPE_LABELS[type] ?? type.replace(/_/g, ' ');
}
