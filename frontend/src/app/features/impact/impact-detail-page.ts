import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { ChangeGroupDetail } from '../../core/change-group.model';
import { ChangeGroupService } from '../../core/change-group.service';
import { ClockService } from '../../core/clock.service';
import { formatCount, formatDuration } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import {
  GRADE_LABELS,
  OutageDetail,
  OutageDeviceEvent,
  OutageSignal,
  OutageSite,
  unresolvedSite,
  outageTitle,
} from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import { TimeContextService } from '../../core/time-context.service';
import { typeLabel } from '../../shared/change-impact';
import { RestoreDialogService, revertChoices } from '../restore/restore-dialog.service';
import {
  clientKindLabel,
  confidence,
  discountLabel,
  effectLabel,
  metricLabel,
  percent,
  ruleLabel,
  statusPill,
  testLabel,
} from './impact-labels';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { PageActions } from '../../shared/page-head';
import { Pill } from '../../shared/status';
import { State } from '../../shared/status';
import { Seg } from '../../shared/seg';

interface SignalRow {
  metric: string;
  effect: string;
  before: string;
  after: string;
  delta: string;
  classifier: string;
  verdict: string;
  flagged: boolean;
  /** Why Mist did not answer for this signal, shown so "not enough data" is not mistaken for calm. */
  error: string;
  tests: { label: string; outcome: string; icon: 'yes' | 'no' | 'unknown' }[];
  /** How many of the tests passed, as the collapsed line says it. */
  testsLine: string;
}

interface DeviceRow {
  name: string;
  event: string;
  port: string;
  at: string;
  /** The changed object and field the event is read against, and how it is tied to them. */
  held: string;
  /** Why the event is not held against the change, on the events that are not. */
  why: string;
  /** When the device reported the matching recovery. */
  ended: string;
}

interface SiteCard {
  id: string;
  name: string;
  pill: { label: string; pill: string } | null;
  grade: string;
  reason: string;
  signals: SignalRow[];
  /** The ports the change touched at the site, one line per changed object, so evidence can be read against them. */
  changed: string[];
  devices: DeviceRow[];
  /** Some evidence names a port, so the table has the column. */
  ports: boolean;
  /** Device events the change's scope watches that are not held against it. */
  seen: DeviceRow[];
  seenPorts: boolean;
  /** Says the flag at this site was taken back, when it was. */
  withdrawn: string;
  clients: string[];
  expected: string[];
  error: string | null;
}

interface TimelineEntry {
  at: number;
  label: string;
  time: string;
  tone: '' | 'is-failed' | 'is-neutral';
}

const OUTCOMES: Record<string, { outcome: string; icon: 'yes' | 'no' | 'unknown' }> = {
  passed: { outcome: 'passed', icon: 'yes' },
  failed: { outcome: 'failed', icon: 'no' },
  not_measured: { outcome: 'could not be measured', icon: 'unknown' },
};

/** Device events that happen on one port. */
const PORT_EVENTS = new Set(['SW_PORT_DOWN', 'SW_POE_PORT_DISABLED']);

function flaggedSite(site: OutageSite): boolean {
  return site.flagged === 'likely' || site.flagged === 'possibly';
}

/**
 * One flagged change: what dropped at each site, the tests behind the verdict,
 * the other changes in its window, and whether people agree.
 */
@Component({
  selector: 'app-impact-detail-page',
  imports: [RouterLink, SkeletonLines, PageHead, PageActions, Pill, State, Seg],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './impact-detail-page.html',
})
export class ImpactDetailPage {
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  private readonly changeGroups = inject(ChangeGroupService);
  private readonly auth = inject(AuthService);
  private readonly restoreDialog = inject(RestoreDialogService);
  protected readonly time = inject(TimeContextService);
  protected readonly clock = inject(ClockService);

  /** The change group, from the route. */
  readonly id = input.required<string>();

  protected readonly outage = signal<OutageDetail | null>(null);
  protected readonly change = signal<ChangeGroupDetail | null>(null);
  protected readonly state = signal<'loading' | 'ready' | 'missing' | 'failed'>('loading');
  protected readonly others = signal<{ id: string; title: string; when: string }[]>([]);
  protected readonly answering = signal(false);
  protected readonly answerFailed = signal(false);
  protected readonly reload = signal(0);
  private request = 0;
  private loadedOrg?: string;

  protected readonly canAnswer = computed(
    () => this.auth.can('operator') && !this.time.isHistorical(),
  );
  protected readonly canRevert = computed(
    () =>
      this.auth.can('operator') &&
      !this.time.isHistorical() &&
      (this.change()?.changed_objects.length ?? 0) > 0,
  );

  protected readonly title = computed(() => {
    const outage = this.outage();
    if (!outage) return 'Impact';
    return this.change()?.title ?? outageTitle(outage, typeLabel);
  });

  protected readonly status = computed(() => {
    const outage = this.outage();
    if (!outage) return null;
    const pill = statusPill(outage);
    let label = pill.label;
    if (pill.pill === 'bad' && outage.since) {
      label = `${label} for ${formatDuration(new Date(outage.since))}`;
    }
    return { label, pill: pill.pill };
  });

  protected readonly meta = computed(() => {
    const outage = this.outage();
    if (!outage) return '';
    const flagged = outage.site_details.filter(flaggedSite).map((site) => site.site_name);
    const parts = [];
    if (flagged.length) parts.push(flagged.join(', '));
    parts.push(
      `changed ${this.clock.when(outage.occurred_at)}${outage.actor ? ` by ${outage.actor}` : ''}`,
    );
    if (outage.state === 'recovered' && outage.since) {
      parts.push(`recovered ${this.clock.when(outage.since)}`);
    }
    return parts.join(' · ');
  });

  protected readonly confidence = computed(() => confidence(this.outage()?.flagged ?? null));

  /** MAC → device name, from what the change reached. */
  private readonly deviceNames = computed(
    () =>
      new Map(
        (this.change()?.affected_devices ?? []).map((device) => [
          device.device_mac.toLowerCase().replace(/[^0-9a-f]/g, ''),
          device.device_name,
        ]),
      ),
  );

  /** Sites with something to show: flagged ones first, then any with evidence. */
  protected readonly siteCards = computed<SiteCard[]>(() => {
    const outage = this.outage();
    if (!outage) return [];
    return outage.site_details
      .filter(
        (site) =>
          flaggedSite(site) ||
          !!site.last_error ||
          site.signals.length > 0 ||
          site.device_evidence.length > 0 ||
          (site.discounted_evidence?.length ?? 0) > 0 ||
          !!site.withdrawn ||
          site.client_evidence.length > 0 ||
          site.expected.length > 0,
      )
      .sort((a, b) => Number(flaggedSite(b)) - Number(flaggedSite(a)))
      .map((site) => this.siteCard(site));
  });

  /** Every site the change reached, with its latest verdict. */
  protected readonly siteRows = computed(() =>
    (this.outage()?.site_details ?? []).map((site) => ({
      id: site.site_id,
      name: site.site_name,
      verdict: this.siteVerdict(site),
      devices: plural(site.devices.length, 'device'),
      checks: plural(site.checks, 'check'),
    })),
  );

  /** What happened, in order; sites where the same thing happened in the same minute share a line. */
  protected readonly timeline = computed<TimelineEntry[]>(() => {
    const outage = this.outage();
    if (!outage) return [];
    const many = outage.site_details.length > 1;
    const groups = new Map<
      string,
      { at: number; label: string; tone: TimelineEntry['tone']; sites: string[] }
    >();
    const add = (
      at: string | null,
      label: string,
      site: string | null,
      tone: TimelineEntry['tone'] = '',
    ) => {
      if (!at) return;
      const time = this.clock.stamp(at);
      const key = `${label}|${time}`;
      const group = groups.get(key) ?? { at: Date.parse(at), label, tone, sites: [] };
      if (site) group.sites.push(site);
      groups.set(key, group);
    };
    add(outage.occurred_at, `Change made${outage.actor ? ` by ${outage.actor}` : ''}`, null);
    for (const site of outage.site_details) {
      const name = site.site_name;
      add(site.pushed_at, 'Applied', name);
      if (flaggedSite(site)) {
        add(site.onset, 'Service dropped', name, 'is-failed');
        add(site.flagged_at, `Flagged as ${site.flagged} caused by the change`, name, 'is-failed');
        add(site.recovered_at, 'Recovered', name);
      }
      if (site.withdrawn) add(site.withdrawn_at ?? null, 'Flag withdrawn', name, 'is-neutral');
      if (site.status === 'active' && site.next_check_at) {
        add(site.next_check_at, 'Next check', name, 'is-neutral');
      }
    }
    return [...groups.entries()]
      .map(([key, group]) => ({
        at: group.at,
        label:
          many && group.sites.length ? `${group.label} at ${joined(group.sites)}` : group.label,
        time: key.split('|')[1],
        tone: group.tone,
      }))
      .sort((a, b) => a.at - b.at);
  });

  protected readonly feedback = computed(() => {
    const outage = this.outage();
    if (!outage) return null;
    return {
      mine: outage.feedback.mine,
      related: outage.feedback.related,
      notRelated: outage.feedback.not_related,
      entries: (outage.feedback_entries ?? []).map((entry) => ({
        who: entry.display_name || entry.email || 'Someone',
        said: entry.verdict === 'related' ? 'confirmed it' : 'said it is not related',
        note: entry.note,
        when: this.clock.when(entry.updated_at),
      })),
    };
  });

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      const id = this.id();
      const historical = this.time.isHistorical();
      this.reload();
      untracked(() => {
        // Do not leave an old organization's change or revert action in the header.
        this.request++;
        if (historical || !org || org !== this.loadedOrg || this.outage()?.change_group_id !== id) {
          this.state.set('loading');
          this.outage.set(null);
          this.change.set(null);
          this.others.set([]);
          this.answerFailed.set(false);
        }
        this.loadedOrg = org;
        if (org && !historical) void this.load(org, id);
      });
    });
  }

  private async load(org: string, id: string): Promise<void> {
    const request = this.request;
    const change = this.changeGroups.peek(org, id).catch(() => null);
    let outage: OutageDetail | null;
    try {
      outage = await this.outages.detail(org, id);
    } catch {
      if (request === this.request) this.state.set('failed');
      return;
    }
    if (request !== this.request) return;
    if (!outage) {
      this.state.set('missing');
      return;
    }
    this.outage.set(outage);
    this.state.set('ready');
    const detail = await change;
    if (request !== this.request) return;
    this.change.set(detail);
    void this.loadOthers(org, outage.overlapping_change_group_ids, request);
  }

  private async loadOthers(org: string, ids: string[], request: number): Promise<void> {
    const rows = await Promise.all(
      ids.slice(0, 8).map((id) =>
        this.changeGroups.peek(org, id).then(
          (change) => ({ id, title: change.title, when: this.clock.stamp(change.occurred_at) }),
          () => null,
        ),
      ),
    );
    if (request === this.request) this.others.set(rows.filter((row) => row !== null));
  }

  protected readonly answerOptions = [
    ['related', 'Yes, it did'],
    ['not_related', 'No, not related'],
  ] as const;

  protected async answer(verdict: 'related' | 'not_related' | null): Promise<void> {
    const org = this.organizations.selected()?.id;
    const outage = this.outage();
    if (!org || !outage || !this.canAnswer() || this.answering()) return;
    const request = this.request;
    this.answering.set(true);
    this.answerFailed.set(false);
    try {
      if (verdict === null) await this.outages.withdraw(org, outage.change_group_id);
      else await this.outages.answer(org, outage.change_group_id, verdict);
      if (request === this.request) this.reload.update((value) => value + 1);
    } catch {
      if (request === this.request) this.answerFailed.set(true);
    } finally {
      this.answering.set(false);
    }
  }

  protected revert(): void {
    const change = this.change();
    if (!change || !this.canRevert()) return;
    this.restoreDialog.open({
      kind: 'restore',
      choices: revertChoices(change, (value) => this.clock.when(value)),
    });
  }

  private siteVerdict(site: OutageSite): string {
    if (unresolvedSite(site)) return 'Impact · unresolved';
    if (flaggedSite(site)) return site.recovered_at ? 'Impact · recovered' : 'Impact · ongoing';
    if (!site.grade) return site.status === 'active' ? 'Checking' : 'Not evaluated';
    return GRADE_LABELS[site.grade];
  }

  private siteCard(site: OutageSite): SiteCard {
    const names = this.deviceNames();
    return {
      id: site.site_id,
      name: site.site_name,
      pill: unresolvedSite(site) ? { label: 'Unresolved', pill: 'warn' } : flaggedSite(site)
        ? site.recovered_at
          ? { label: 'Recovered', pill: 'warn' }
          : { label: 'Ongoing', pill: 'bad' }
        : null,
      grade: site.flagged
        ? `${GRADE_LABELS[site.flagged]}${site.recovered_at ? ', then recovered' : ''}`
        : site.grade
          ? GRADE_LABELS[site.grade]
          : '',
      reason: site.reason ?? '',
      signals: site.signals.map((signal) => this.signalRow(signal)),
      changed: site.scope.flatMap((item) => {
        if (!item.ports?.length) return [];
        const disabled = new Set(item.disabled_ports ?? []);
        const ports = item.ports.map((port) => (disabled.has(port) ? `${port} (disabled)` : port));
        const on = item.object?.object_name ? ` on ${item.object.object_name}` : '';
        return [
          `The change touched ${ports.length === 1 ? 'port' : 'ports'} ${joined(ports)}${on}${item.all_ports ? ', and settings that apply to every port' : ''}.`,
        ];
      }),
      devices: site.device_evidence.map((event) => this.deviceRow(event, names)),
      ports: site.device_evidence.some((event) => event.port || PORT_EVENTS.has(event.event_type)),
      seen: (site.discounted_evidence ?? []).map((event) => this.deviceRow(event, names)),
      seenPorts: (site.discounted_evidence ?? []).some(
        (event) => event.port || PORT_EVENTS.has(event.event_type),
      ),
      withdrawn: site.withdrawn
        ? `This change was flagged as ${site.withdrawn} here${site.withdrawn_at ? ` until ${this.clock.stamp(site.withdrawn_at)}` : ''}. The flag was withdrawn: what raised it is not held against the change.`
        : '',
      clients: site.client_evidence.map(
        (client) =>
          `${clientKindLabel(client.kind)} rose from ${formatCount(client.before)} to ${formatCount(client.after)}${client.effect ? ` (${effectLabel(client.effect).toLowerCase()})` : ''}.`,
      ),
      expected: site.expected.map((item) =>
        item.expected === 'clients_leave_ssid'
          ? `Clients left ${item.ssid ? `SSID “${item.ssid}”` : 'the removed SSID'}, which the change intended.`
          : item.expected === 'ports_disabled'
            ? 'What was behind the disabled ports went down, which the change intended.'
            : 'The change had its intended effect.',
      ),
      error: site.last_error,
    };
  }

  private deviceRow(event: OutageDeviceEvent, names: Map<string, string>): DeviceRow {
    const object = event.object
      ? [event.object.object_name, (event.paths ?? []).slice(0, 2).join(', ')].filter(Boolean).join(' · ')
      : '';
    const more = (event.paths?.length ?? 0) > 2 ? ` and ${event.paths!.length - 2} more` : '';
    const rule = ruleLabel(event.rule);
    return {
      name:
        names.get(event.device_mac.toLowerCase().replace(/[^0-9a-f]/g, '')) ??
        (event.device_name || event.device_mac),
      event: event.event_type,
      port: event.port || (PORT_EVENTS.has(event.event_type) ? 'Not recorded' : ''),
      at: this.clock.time(event.at, true),
      held: object ? `${object}${more}${rule ? `: ${rule}` : ''}` : rule,
      why: discountLabel(event.discount),
      ended: event.ended_at ? this.clock.time(event.ended_at, true) : '',
    };
  }

  private signalRow(signal: OutageSignal): SignalRow {
    const flagged = signal.grade === 'likely' || signal.grade === 'possibly';
    return {
      metric: metricLabel(signal.metric),
      effect: effectLabel(signal.effect),
      before: percent(signal.before),
      after: percent(signal.after),
      delta: signal.before === null || signal.after === null
        ? '–'
        : pointChange(signal.before, signal.after),
      classifier: signal.after === null ? '' : signal.classifier ?? '',
      verdict: GRADE_LABELS[signal.grade],
      flagged,
      error: signal.error ?? '',
      tests: signal.tests.map((test) => ({
        label: testLabel(test.test),
        ...(OUTCOMES[test.outcome] ?? OUTCOMES['not_measured']),
      })),
      testsLine: testsLine(signal),
    };
  }
}

/** "2 of 6 tests passed, 3 not measured": how far a signal got toward being held against the change. */
function testsLine(signal: OutageSignal): string {
  const count = (outcome: string) => signal.tests.filter((test) => test.outcome === outcome).length;
  const skipped = count('not_measured');
  const line = `${count('passed')} of ${plural(signal.tests.length, 'test')} passed`;
  return skipped ? `${line}, ${skipped} not measured` : line;
}

function joined(parts: string[]): string {
  return parts.length > 1
    ? `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}`
    : (parts[0] ?? '');
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}

/** The difference in the degraded share, in percentage points. */
function pointChange(before: number, after: number): string {
  const points = Math.round((after - before) * 1000) / 10;
  return `${points > 0 ? '+' : ''}${points.toFixed(1)}`;
}
