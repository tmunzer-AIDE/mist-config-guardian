import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { formatCount, formatRelative } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { dismissed, OutageSummary, outageTitle } from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import { OverviewService, SafetyNetStatus } from '../../core/overview.service';
import { TimeContextService, TimeRange } from '../../core/time-context.service';
import { TimelineService } from '../../core/timeline.service';
import { UiStateService } from '../../core/ui-state.service';
import { appliesTo, impactBadge, typeLabel } from '../../shared/change-impact';
import { SkeletonLines } from '../../shared/skeleton-lines';

/** One row of "Needs attention": what happened, and the one action it asks for. */
export interface AttentionItem {
  key: string;
  pill: string;
  tone: 'p-red' | 'p-amber';
  context: string;
  title: string;
  detail: string;
  action: string;
  /** Null when the signed-in role cannot open what the item is about. */
  link: string[] | null;
  query?: Record<string, string | number>;
  /** Said instead of the action when there is no link. */
  note?: string;
}

/** One bar of the changes chart. */
interface ChartBin {
  start: number;
  end: number;
  label: string;
  count: number;
  incidents: number;
}

const RANGE_WORDS: Record<TimeRange, string> = {
  '24h': 'the last 24 hours',
  '7d': 'the last 7 days',
  '30d': 'the last 30 days',
};

/** The markers read stops at the newest 200 changes. */
const MARKER_CAP = 200;

const CHART_WIDTH = 720;
/** "Sat 21", for a calendar day keyed by its UTC midnight. */
const AXIS_DAY = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC',
  weekday: 'short',
  day: 'numeric',
});
const CHART_BASE = 160;
const CHART_TOP = 36;

@Component({
  selector: 'app-overview-page',
  imports: [RouterLink, SkeletonLines],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'page-flow' },
  templateUrl: './overview-page.html',
  styleUrl: './overview-page.scss',
})
export class OverviewPage {
  private readonly ui = inject(UiStateService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly auth = inject(AuthService);
  private readonly outages = inject(OutageService);
  private readonly timeline = inject(TimelineService);
  protected readonly clock = inject(ClockService);
  protected readonly overview = inject(OverviewService);
  protected readonly time = inject(TimeContextService);

  /** The read on screen; a superseded one reports nothing. */
  private scope = new AbortController();

  protected readonly organization = this.organizations.selected;
  protected readonly model = this.overview.overview;
  protected readonly historical = computed(
    () => this.model()?.historical ?? this.time.isHistorical(),
  );
  protected readonly rangeWords = computed(() => RANGE_WORDS[this.time.range()]);

  /** The flagged changes in the window, or null when the detection could not be read. */
  protected readonly incidents = signal<OutageSummary[] | null>([]);
  private readonly incidentsByChange = computed(
    () => new Map((this.incidents() ?? []).map((outage) => [outage.change_group_id, outage])),
  );

  protected readonly subtitle = computed(() => {
    const name = this.organization()?.name;
    if (!name) return 'What needs you now, and what changed lately.';
    return this.historical()
      ? `What changed in ${name} up to the instant you are viewing.`
      : `What needs you now, and what changed lately in ${name}.`;
  });

  protected readonly attention = computed<AttentionItem[]>(() => {
    const model = this.model();
    if (!model || model.historical) return [];
    const items: AttentionItem[] = [];
    const titles = new Map(model.change_groups.map((group) => [group.id, group.title]));
    // Restores and their approvals open on operator pages: a viewer sees that
    // they are waiting, not a button the route guard would refuse.
    const operator = this.auth.can('operator');
    const restoreLink = (id: string) => (operator ? ['/restores', id] : null);
    const restoreNote = operator ? undefined : 'An operator or administrator can review it.';
    for (const outage of this.incidents() ?? []) {
      if (outage.state !== 'ongoing' || dismissed(outage)) continue;
      const since = outage.since
        ? ` ${formatRelative(new Date(outage.since)).replace(/ ago$/, '')}`
        : '';
      items.push({
        key: `incident-${outage.change_group_id}`,
        pill: `Impact · ongoing${since}`,
        tone: 'p-red',
        context: plural(outage.affected_sites || outage.sites, 'site'),
        title: outage.reason ?? 'The outage detection flagged an effect after this change.',
        detail: `Suspected change: ${titles.get(outage.change_group_id) ?? outageTitle(outage, typeLabel)}${outage.actor ? ` by ${outage.actor}` : ''}, ${this.clock.when(outage.occurred_at)}.`,
        action: 'Review impact',
        link: ['/impact', outage.change_group_id],
      });
    }
    for (const restore of model.failed_restores) {
      items.push({
        key: `restore-${restore.id}`,
        pill: 'Restore failed',
        tone: 'p-red',
        context: formatRelative(new Date(restore.failed_at)),
        title: restore.title,
        detail: restore.compensation_available
          ? `${restore.detail} The part it applied can be reversed.`
          : restore.detail,
        action: restore.compensation_available ? 'Undo what it applied' : 'Review restore',
        link: restoreLink(restore.id),
        query: {},
        note: restoreNote,
      });
    }
    for (const approval of model.pending_approvals) {
      items.push({
        key: `approval-${approval.id}`,
        pill: 'Approval needed',
        tone: 'p-amber',
        context: `Requested ${formatRelative(new Date(approval.requested_at))}`,
        title: approval.title,
        detail: `Requested by ${approval.requested_by_email}. ${approval.detail}`,
        action: 'Review request',
        link: restoreLink(approval.restore_operation_id),
        query: {},
        note: restoreNote,
      });
    }
    for (const item of model.safety_net) {
      if (item.status === 'ok') continue;
      items.push({
        key: `safety-${item.key}`,
        pill: item.status === 'crit' ? 'Backup failing' : 'Backup needs attention',
        tone: item.status === 'crit' ? 'p-red' : 'p-amber',
        context: item.detail === '—' ? '' : item.detail,
        title: item.label,
        detail: SAFETY_HELP[item.key],
        action: 'Open organization settings',
        link: ['/settings'],
        query: { tab: 'organizations' },
      });
    }
    return items;
  });

  /** Something red is waiting: an ongoing impact, a failed restore or a failing backup. */
  protected readonly urgent = computed(() =>
    this.attention().some((item) => item.tone === 'p-red'),
  );

  protected readonly total = computed(() => this.model()?.counts.change_groups ?? 0);

  protected readonly totalNote = computed(() => {
    const model = this.model();
    if (!model) return '';
    const parts: string[] = [];
    if (this.time.range() !== '24h' && !model.historical) {
      const today = this.timeline.markers().filter((m) => this.clock.dayOffset(m.at) === 0).length;
      parts.push(`${formatCount(today)} today`);
    }
    parts.push(`${formatCount(model.counts.mine)} by you`);
    const flagged = this.incidents();
    if (!model.historical && flagged) parts.push(`${formatCount(flagged.length)} with impact`);
    return parts.join(' · ');
  });

  /** The chart's bars: hours over a day, days over a week or a month. */
  protected readonly bins = computed<ChartBin[]>(() => {
    const bounds = this.timeline.bounds();
    if (!bounds) return [];
    const hourly = this.time.range() === '24h';
    const step = hourly ? 3_600_000 : 86_400_000;
    const bins: ChartBin[] = [];
    if (hourly) {
      const end = Math.ceil(bounds.end.getTime() / step) * step;
      for (let start = end - 24 * step; start < end; start += step) {
        bins.push({
          start,
          end: start + step,
          label: this.clock.time(new Date(start)),
          count: 0,
          incidents: 0,
        });
      }
    } else {
      // Calendar days in the account's zone, keyed by their UTC midnight so
      // that daylight saving never doubles or drops a day.
      const days = this.time.range() === '7d' ? 7 : 30;
      const today = Date.parse(`${this.clock.dayKey(bounds.end)}T00:00:00Z`);
      for (let offset = days - 1; offset >= 0; offset--) {
        const start = today - offset * step;
        const label = offset === 0 ? 'Today' : AXIS_DAY.format(new Date(start));
        bins.push({ start, end: start + step, label, count: 0, incidents: 0 });
      }
    }
    const index = (at: string): number => {
      if (hourly) {
        const time = Date.parse(at);
        return bins.findIndex((bin) => time >= bin.start && time < bin.end);
      }
      const key = Date.parse(`${this.clock.dayKey(at)}T00:00:00Z`);
      return bins.findIndex((bin) => bin.start === key);
    };
    for (const marker of this.timeline.markers()) {
      const found = index(marker.at);
      if (found >= 0) bins[found].count++;
    }
    for (const outage of this.incidents() ?? []) {
      const found = index(outage.occurred_at);
      if (found >= 0) bins[found].incidents++;
    }
    return bins;
  });

  protected readonly chart = computed(() => {
    const bins = this.bins();
    if (!bins.length) return null;
    const slot = (CHART_WIDTH - 48) / bins.length;
    const width = Math.max(4, Math.min(52, slot * 0.72));
    const peak = Math.max(1, ...bins.map((bin) => bin.count));
    const labelled = bins.length <= 12;
    const every = bins.length <= 12 ? 1 : bins.length <= 24 ? 4 : 5;
    const bars = bins.map((bin, i) => {
      const height = bin.count ? Math.max(3, ((CHART_BASE - CHART_TOP) * bin.count) / peak) : 0;
      const center = 24 + slot * i + slot / 2;
      return {
        key: bin.start,
        x: center - width / 2,
        center,
        y: CHART_BASE - height,
        width,
        height,
        count: bin.count,
        label: (bins.length - 1 - i) % every === 0 ? bin.label : '',
        incidents: labelled && bin.incidents ? `${formatCount(bin.incidents)} with impact` : '',
      };
    });
    const summary = bins
      .map(
        (bin) =>
          `${bin.label} ${bin.count}${bin.incidents ? `, ${bin.incidents} with impact` : ''}`,
      )
      .join(', ');
    return {
      bars,
      labelled,
      summary: `Changes per ${this.time.range() === '24h' ? 'hour' : 'day'}: ${summary}`,
    };
  });

  /** Said when the chart could not count every change in the window. */
  protected readonly chartNote = computed(() => {
    const markers = this.timeline.markers().length;
    return markers >= MARKER_CAP && this.total() > markers
      ? `The chart counts the newest ${formatCount(markers)} of these changes.`
      : '';
  });

  protected readonly metrics = computed(() => {
    const model = this.model();
    if (!model) return [];
    const incidents = this.incidents();
    const ongoing = incidents?.filter((o) => o.state === 'ongoing').length ?? 0;
    const recovered = incidents?.filter((o) => o.state === 'recovered').length ?? 0;
    return [
      {
        key: 'incidents',
        label: 'Impact',
        value: model.historical ? '–' : incidents === null ? '–' : formatCount(incidents.length),
        note: model.historical
          ? 'Not shown for a past instant'
          : incidents === null
            ? 'Outage detection unavailable'
            : incidents.length
              ? `${ongoing} ongoing · ${recovered} recovered`
              : 'No impact detected',
        link: model.historical ? null : ['/impact'],
        query: {},
      },
      {
        key: 'approvals',
        label: 'Approvals waiting',
        value: model.historical ? '–' : formatCount(model.counts.pending_approvals),
        note: model.historical
          ? 'Not shown for a past instant'
          : 'Restores waiting for a second administrator',
        link: model.historical || !this.canRestore() ? null : ['/restores'],
        query: {},
      },
      {
        key: 'failed',
        label: 'Failed restores',
        value: model.historical ? '–' : formatCount(model.counts.failed_restores),
        note: model.historical ? 'Not shown for a past instant' : 'Restores that stopped part way',
        link: model.historical || !this.canRestore() ? null : ['/restores'],
        query: {},
      },
      {
        key: 'mine',
        label: 'Your changes',
        value: formatCount(model.counts.mine),
        note: `In ${this.rangeWords()}`,
        link: null,
        query: {},
      },
    ];
  });

  protected readonly latest = computed(() =>
    (this.model()?.change_groups ?? []).slice(0, 6).map((group) => ({
      id: group.id,
      time:
        this.clock.dayOffset(group.occurred_at) === 0
          ? this.clock.time(group.occurred_at)
          : this.clock.when(group.occurred_at),
      title: group.title,
      summary: appliesTo(group.devices_label),
      actor: group.actor ?? 'Unattributed',
      impact: impactBadge(group, this.incidentsByChange().get(group.id)),
    })),
  );

  protected readonly health = computed(() => {
    const model = this.model();
    if (!model || model.historical) return null;
    const worst: SafetyNetStatus = model.safety_net.some((i) => i.status === 'crit')
      ? 'crit'
      : model.safety_net.some((i) => i.status === 'warn')
        ? 'warn'
        : 'ok';
    const facts = model.safety_net.map((item) => ({
      key: item.key,
      label: SAFETY_TOPICS[item.key] ?? item.key,
      detail: item.detail && item.detail !== '—' ? `${item.label} · ${item.detail}` : item.label,
      status: item.status,
    }));
    if (model.latest_snapshot_at) {
      const objects = model.latest_snapshot_objects;
      facts.push({
        key: 'snapshot' as never,
        label: 'Last full snapshot',
        detail: `${this.clock.when(model.latest_snapshot_at)}${objects !== null ? ` · ${formatCount(objects)} objects` : ''}`,
        status: 'ok',
      });
    }
    return {
      pill: worst === 'ok' ? 'Healthy' : worst === 'warn' ? 'Needs attention' : 'Failing',
      tone: worst === 'ok' ? 'p-good' : worst === 'warn' ? 'p-amber' : 'p-red',
      facts,
    };
  });

  protected readonly emptyTitle = computed(() => {
    const organization = this.organization();
    if (!organization) {
      return this.organizations.isEmpty()
        ? 'No organization onboarded yet'
        : 'No organization selected';
    }
    return organization.status !== 'verified'
      ? `No snapshot yet for ${organization.name}`
      : 'No changes in this period';
  });

  protected readonly emptyBody = computed(() => {
    const organization = this.organization();
    if (!organization) {
      return this.organizations.isEmpty()
        ? 'Configuration history and change monitoring begin once a Mist organization is onboarded in Settings.'
        : 'Choose an organization from the menu at the top to see its changes.';
    }
    return organization.status !== 'verified'
      ? 'Its Mist token has not been verified and no first snapshot has run yet. History and monitoring begin after the first snapshot.'
      : `Nothing was changed in ${this.rangeWords()}.`;
  });

  /** Setup is where an unverified organization, or a first one, comes from. */
  protected readonly setupOffered = computed(() => {
    const organization = this.organization();
    return organization ? organization.status !== 'verified' : this.organizations.isEmpty();
  });

  protected readonly canRestore = computed(() => this.auth.can('operator'));

  constructor() {
    // The as-of instant is an input to the read, not only to the banner: the
    // server ends the window there and leaves out what has no past.
    effect(() => {
      const organizationId = this.organizations.selected()?.id;
      const range = this.time.range();
      const asOf = this.time.asOf();
      if (!organizationId) return;
      untracked(() => {
        // A read the page has moved on from must not hold the shell skeleton
        // up or raise a banner about a window nobody is looking at.
        this.scope.abort();
        this.scope = new AbortController();
        const signal = this.scope.signal;
        void this.ui.track(
          'Loading overview',
          () => this.overview.load(organizationId, range, asOf),
          signal,
        );
        this.incidents.set([]);
        if (asOf) return;
        this.outages.attention(organizationId, range).then(
          (page) => !signal.aborted && this.incidents.set(page.items),
          () => !signal.aborted && this.incidents.set(null),
        );
      });
    });

    inject(DestroyRef).onDestroy(() => this.scope.abort());
  }

  protected readonly base = CHART_BASE;
  /** The four counts' labels, drawn while their values load. */
  protected readonly metricLabels = [
    'Impact',
    'Approvals waiting',
    'Failed restores',
    'Your changes',
  ];
}

const SAFETY_TOPICS: Record<string, string> = {
  backup: 'Backup',
  webhook: 'Capture',
  reconciliation: 'Full check',
  credential: 'Mist token',
};

const SAFETY_HELP: Record<string, string> = {
  backup: 'Without a recent snapshot, a restore may miss recent objects.',
  webhook:
    'Changes are captured from the Mist audit webhook. Check that it is configured and reaching this service.',
  reconciliation: 'The periodic full check catches changes the webhook missed.',
  credential: 'The Mist token is how this service reads your configuration.',
};

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}
