import { ImpactQuality, incidentState } from '../../core/outage.model';
import { LiveService } from '../../core/live.service';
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
import { Router, RouterLink } from '@angular/router';

import { ClockService } from '../../core/clock.service';
import { formatCount, formatDuration } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import {
  dismissed,
  OutageFeedbackSummary,
  outageTitle,
  OutageSummary,
} from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import { ChangeGroupSummary } from '../../core/change-group.model';
import { OverviewService } from '../../core/overview.service';
import { outcomeOf, outcomePill } from '../overview/overview-insights';
import { TimeContextService, TimeRange } from '../../core/time-context.service';
import { typeLabel } from '../../shared/change-impact';
import { confidence, statusPill } from './impact-labels';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { Pill } from '../../shared/status';

export type ImpactFilter = 'ongoing' | 'unresolved' | 'recovered' | 'not_related' | 'all';

const FILTERS: ImpactFilter[] = ['ongoing', 'unresolved', 'recovered', 'not_related', 'all'];
const FILTER_LABELS: Record<ImpactFilter, string> = {
  ongoing: 'Ongoing',
  unresolved: 'Unresolved',
  recovered: 'Recovered',
  not_related: 'Not related',
  all: 'All',
};
const RANGE_LABELS: Record<TimeRange, string> = {
  '24h': 'the last 24 hours',
  '7d': 'the last 7 days',
  '30d': 'the last 30 days',
};

interface ImpactRow {
  id: string;
  /** Where the title leads: the impact detail when the detection has one, else the change. */
  link: string[];
  title: string;
  reason: string;
  status: { label: string; pill: string };
  sites: string;
  when: string;
  actor: string;
  now: string;
  confidence: string;
  feedback: string;
}

/** Flagged likely or possibly at some point: what the incident filters list. */
function isFlagged(outage: OutageSummary): boolean {
  return outage.flagged !== null;
}

function filterOf(outage: OutageSummary): Exclude<ImpactFilter, 'all'> {
  if (dismissed(outage)) return 'not_related';
  return incidentState(outage) ?? 'unresolved';
}

/**
 * Impact: the changes the outage detection linked to a drop in service, one
 * row per change, ongoing, unresolved or recovered, with what people said of them. "All"
 * lists every change in the window, with its outcome when nothing was flagged
 * (no impact, watching, not monitored and why).
 */
@Component({
  selector: 'app-impact-list-page',
  imports: [RouterLink, SkeletonLines, PageHead, Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './impact-list-page.html',
})
export class ImpactListPage {
  private readonly router = inject(Router);
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  private readonly overview = inject(OverviewService);
  protected readonly time = inject(TimeContextService);
  protected readonly clock = inject(ClockService);

  /** `?status=` the filter in the address. */
  readonly status = input<string>();
  readonly q = input<string>();
  readonly page = input<string>();
  protected readonly pageSize = 25;
  protected readonly totalEvaluated = signal(0);
  protected readonly changeCount = computed(() => this.changes()?.length ?? 0);
  protected readonly totalChanges = signal<number | null>(null);
  protected readonly incomplete = computed(() => (this.items()?.length ?? 0) < this.totalEvaluated());
  protected readonly loadingMore = signal(false);
  protected readonly moreFailed = signal(false);

  protected readonly filters = FILTERS;
  protected readonly filterLabels = FILTER_LABELS;
  /** The detection's row for every change it evaluated in the window. */
  protected readonly items = signal<OutageSummary[] | null>(null);
  /** Every change in the window, or null when the list could not be read. */
  private readonly changes = signal<ChangeGroupSummary[] | null>(null);
  private readonly feedback = signal<OutageFeedbackSummary>({});
  /** When the detection evaluated its first change, as the list says. */
  private readonly detectionSince = signal<string | null | undefined>(undefined);
  protected readonly failed = signal(false);
  protected readonly reload = signal(0);
  private request = 0;

  protected readonly filter = computed<ImpactFilter>(() => {
    const asked = this.status() as ImpactFilter;
    return FILTERS.includes(asked) ? asked : 'all';
  });

  /** Merge before filtering. Keep timestamps and counts raw until their page is visible. */
  private readonly records = computed(() => {
    const byId = new Map((this.items() ?? []).map((item) => [item.change_group_id, item]));
    const records: { change?: ChangeGroupSummary; outage?: OutageSummary; at: number }[] = [];
    for (const change of this.changes() ?? []) {
      records.push({ change, outage: byId.get(change.id), at: Date.parse(change.occurred_at) });
      byId.delete(change.id);
    }
    for (const outage of byId.values()) {
      records.push({ outage, at: Date.parse(outage.occurred_at) });
    }
    return records.sort((a, b) => b.at - a.at);
  });

  private readonly matches = computed(() => {
    const term = typeof this.q() === 'string' ? this.q()?.trim().toLowerCase() : '';
    if (!term) return this.records();
    return this.records().filter(({ change, outage }) =>
      [
        change?.title,
        change?.actor,
        change?.audit_id,
        outage?.actor,
        outage?.audit_id,
        outage?.reason,
        ...(outage?.objects ?? change?.objects ?? []).map((o) => o.object_name),
      ].some((value) => value?.toLowerCase().includes(term)),
    );
  });

  protected readonly counts = computed(() => {
    const counts = { ongoing: 0, unresolved: 0, recovered: 0, not_related: 0, all: this.matches().length };
    for (const { outage } of this.matches()) {
      if (outage && isFlagged(outage)) counts[filterOf(outage)]++;
    }
    return counts;
  });

  protected readonly resultCount = computed(() => this.counts()[this.filter()]);
  protected readonly offset = computed(() => {
    const page = Number(this.page());
    const last = Math.ceil(this.resultCount() / this.pageSize);
    return Number.isSafeInteger(page) ? Math.max(0, Math.min(last, page) - 1) * this.pageSize : 0;
  });

  protected readonly rows = computed<ImpactRow[]>(() => {
    const filter = this.filter();
    const now = new Date();
    return this.matches()
      .filter(({ outage }) => filter === 'all' || (outage && isFlagged(outage) && filterOf(outage) === filter))
      .slice(this.offset(), this.offset() + this.pageSize)
      .map(({ change, outage }) => {
        if (outage && isFlagged(outage)) return this.flaggedRow(outage, now);
        return change ? this.quietRow(change, outage, now) : this.evaluatedRow(outage!, now);
      });
  });

  private flaggedRow(outage: OutageSummary, now: Date): ImpactRow {
    return {
      id: outage.change_group_id,
      link: ['/impact', outage.change_group_id],
      title: outageTitle(outage, typeLabel),
      reason: outage.reason ?? 'The outage detection flagged an effect after this change.',
      status: statusPill(outage),
      sites:
        outage.state === 'ongoing'
          ? `${formatCount(outage.affected_sites)} of ${plural(outage.sites, 'site')}`
          : plural(outage.sites, 'site'),
      when: this.clock.when(outage.occurred_at, now),
      actor: outage.actor ?? 'Unattributed',
      now: this.now(outage, now),
      confidence: confidence(outage.flagged),
      feedback: feedbackLine(outage),
    };
  }

  /** A change nothing was flagged for: its outcome, and why when it was not watched. */
  private quietRow(
    change: ChangeGroupSummary,
    outage: OutageSummary | undefined,
    now: Date,
  ): ImpactRow {
    const result = outcomeOf(
      change, outage, !!outage || !this.incomplete(), now.getTime(), this.detectionSince(),
    );
    const pill = outage ? statusPill(outage) : outcomePill(result) ?? { label: 'Unknown', pill: 'off' };
    return {
      id: change.id,
      link: outage ? ['/impact', change.id] : ['/changes', change.id],
      title: change.title,
      reason: quietReason(result.outcome, result.reason, outage),
      status: pill,
      sites: outage ? plural(outage.sites, 'site') : '–',
      when: this.clock.when(change.occurred_at, now),
      actor: change.actor ?? 'Unattributed',
      now: '–',
      confidence: '–',
      feedback: '',
    };
  }

  private evaluatedRow(outage: OutageSummary, now: Date): ImpactRow {
    const result = outcomeOf(
      { occurred_at: outage.occurred_at } as ChangeGroupSummary,
      outage,
      true,
    );
    return {
      ...this.flaggedRow(outage, now),
      reason: quietReason(result.outcome, result.reason, outage),
      status: statusPill(outage),
      now: '–',
      confidence: '–',
    };
  }

  protected readonly subtitle = computed(() => {
    const items = this.items();
    if (items === null) return '';
    const flagged = items.filter(isFlagged).length;
    const range = RANGE_LABELS[this.time.range()];
    const partial = this.incomplete() || this.totalChanges() !== this.changes()?.length;
    return `${plural(flagged, 'flagged change')} of ${plural(this.records().length, 'change')}${partial ? ' loaded' : ''} in ${range}`;
  });

  /** Answers over the window, per grade: how often a flag was right. */
  protected readonly feedbackNote = computed(() => {
    const parts = (['likely', 'possibly'] as const)
      .map((grade) => {
        const counts = this.feedback()[grade];
        if (!counts || counts.related + counts.not_related === 0) return '';
        const confidenceWord = grade === 'likely' ? 'high' : 'medium';
        return `${confidenceWord} confidence flags were confirmed ${counts.related} ${counts.related === 1 ? 'time' : 'times'} and called unrelated ${counts.not_related} ${counts.not_related === 1 ? 'time' : 'times'}`;
      })
      .filter(Boolean);
    if (!parts.length) return '';
    const text = parts.join('. In this window, ');
    return `In this window, ${text}.`;
  });

  protected readonly emptyTitle = computed(() =>
    this.filter() === 'all'
      ? `No change in ${RANGE_LABELS[this.time.range()]}`
      : `No ${FILTER_LABELS[this.filter()].toLowerCase()} impact in ${RANGE_LABELS[this.time.range()]}`,
  );

  protected readonly live = inject(LiveService);

  protected readonly quality = signal<ImpactQuality | null>(null);
  protected readonly confirmation = computed(() => {
    const q = this.quality();
    if (!q || !(q.confirmed + q.unrelated)) return null;
    return Math.round(100 * q.confirmed / (q.confirmed + q.unrelated));
  });

  constructor() {
    let previous = '';
    effect(() => {
      const org = this.organizations.selected()?.id;
      const range = this.time.range();
      const historical = this.time.isHistorical();
      const key = JSON.stringify([org, range, historical, this.reload()]);
      const reset = previous !== key;
      previous = key;
      if (!historical) this.live.activity();
      untracked(() => {
        this.request++;
        if (reset) {
          this.items.set(null);
          this.changes.set(null);
          this.quality.set(null);
        }
        this.loadingMore.set(false);
        this.moreFailed.set(false);
        if (org && !historical) void this.load(org, range);
      });
    });
  }

  private async load(org: string, range: TimeRange): Promise<void> {
    const request = this.request;
    this.failed.set(false);
    try {
      const [page, changes] = await Promise.all([
        this.outages.list(org, { range, grade: 'all' }),
        // Without the change list, "All" falls back to the evaluated changes.
        this.overview.changes(org, range, null).catch(() => null),
      ]);
      if (request !== this.request) return;
      this.changes.set(changes?.items ?? null);
      this.totalChanges.set(changes?.total ?? null);
      this.totalEvaluated.set(page.total);
      this.quality.set(page.quality ?? null);
      const visible = this.items()?.length ?? 0;
      this.items.set(page.items);
      while (
        request === this.request && (this.items()?.length ?? 0) < visible &&
        this.incomplete() && !this.moreFailed() && !this.loadingMore()
      ) {
        await this.loadMore();
      }
      if (request !== this.request) return;
      this.feedback.set(page.feedback ?? {});
      this.detectionSince.set(page.detection_since);
    } catch {
      if (request === this.request) this.failed.set(true);
    }
  }

  protected async loadMore(): Promise<void> {
    const org = this.organizations.selected()?.id;
    const items = this.items();
    if (!org || !items || this.loadingMore()) return;
    const request = this.request;
    this.moreFailed.set(false);
    this.loadingMore.set(true);
    try {
      const next = await this.outages.list(org, {
        range: this.time.range(), grade: 'all', skip: items.length,
      });
      if (request !== this.request) return;
      const merged = new Map([...items, ...next.items].map((item) => [item.change_group_id, item]));
      this.totalEvaluated.set(next.total);
      this.items.set([...merged.values()]);
      this.moreFailed.set(merged.size === items.length && merged.size < next.total);
    } catch {
      if (request === this.request) this.moreFailed.set(true);
    } finally {
      if (request === this.request) this.loadingMore.set(false);
    }
  }

  protected turn(direction: number): void {
    this.show(this.filter(), this.q(), this.offset() / this.pageSize + 1 + direction);
    document.getElementById('impact-heading')?.focus();
  }

  protected show(filter: ImpactFilter, term = this.q(), page = 1): void {
    void this.router.navigate(['/impact'], {
      queryParams: {
        status: filter === 'all' ? null : filter,
        ...(term ? { q: term } : {}),
        ...(page > 1 ? { page } : {}),
      },
      replaceUrl: true,
    });
  }

  private now(outage: OutageSummary, now: Date): string {
    if (outage.state === 'unresolved') return 'Recovery unconfirmed';
    if (outage.state === 'ongoing') {
      if (outage.grade === 'not_enough_data' || outage.grade === 'not_monitored') {
        return 'Recovery unconfirmed';
      }
      return outage.since
        ? `Ongoing for ${formatDuration(new Date(outage.since), now)}`
        : 'Ongoing';
    }
    if (outage.state !== 'recovered') return '–';
    return outage.since ? `Recovered ${this.clock.when(outage.since, now)}` : 'Recovered';
  }
}

function quietReason(
  outcome: string,
  why: string | null,
  outage: OutageSummary | undefined,
): string {
  if (outage && (outage.grade === 'unrelated' || outage.grade === 'expected_effect' ||
      outage.grade === 'not_enough_data' || (!outage.grade && outage.status === 'final'))) {
    return outage.reason ?? 'No further evidence was recorded.';
  }
  switch (outcome) {
    case 'none':
      return outage
        ? `No drop in service at the ${plural(outage.sites, 'site')} it reached.`
        : 'No drop in service after it.';
    case 'watching':
      return 'Being watched: the verdict comes once the check window has passed.';
    case 'unmonitored':
      return `Not monitored: ${why ?? 'no site in its scope'}.`;
    default:
      return 'Load more evaluations to check this change.';
  }
}

function feedbackLine(outage: OutageSummary): string {
  const { related, not_related } = outage.feedback;
  if (!related && !not_related) return '';
  const parts = [];
  if (related) parts.push(`${related} confirmed`);
  if (not_related) parts.push(`${not_related} said not related`);
  return parts.join(' · ');
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}
