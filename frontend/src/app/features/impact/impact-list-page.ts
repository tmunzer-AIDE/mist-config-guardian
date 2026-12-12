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

export type ImpactFilter = 'ongoing' | 'recovered' | 'not_related' | 'all';

const FILTERS: ImpactFilter[] = ['ongoing', 'recovered', 'not_related', 'all'];
const FILTER_LABELS: Record<ImpactFilter, string> = {
  ongoing: 'Ongoing',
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
  occurredAt: string;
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

/** Flagged likely or possibly at some point: what Ongoing, Recovered and Not related list. */
function isFlagged(outage: OutageSummary): boolean {
  return outage.flagged !== null;
}

function filterOf(outage: OutageSummary): Exclude<ImpactFilter, 'all'> {
  if (dismissed(outage)) return 'not_related';
  return outage.state === 'ongoing' ? 'ongoing' : 'recovered';
}

/**
 * Impact: the changes the outage detection linked to a drop in service, one
 * row per change, ongoing or recovered, with what people said of them. "All"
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

  protected readonly counts = computed(() => {
    const counts: Record<ImpactFilter, number> = {
      ongoing: 0,
      recovered: 0,
      not_related: 0,
      all: 0,
    };
    for (const outage of (this.items() ?? []).filter(isFlagged)) {
      counts[filterOf(outage)] += 1;
    }
    counts.all = this.everyRow().length;
    return counts;
  });

  /** One row per change in the window, newest first. */
  private readonly everyRow = computed<ImpactRow[]>(() => {
    const items = this.items() ?? [];
    const now = new Date();
    const byChange = new Map(items.map((outage) => [outage.change_group_id, outage]));
    const rows: ImpactRow[] = [];
    const seen = new Set<string>();
    for (const change of this.changes() ?? []) {
      seen.add(change.id);
      const outage = byChange.get(change.id);
      rows.push(
        outage && isFlagged(outage)
          ? this.flaggedRow(outage, now)
          : this.quietRow(change, outage, now),
      );
    }
    // Evaluated changes the change list did not bring (past its cap, or unreadable).
    for (const outage of items) {
      if (seen.has(outage.change_group_id)) continue;
      rows.push(isFlagged(outage) ? this.flaggedRow(outage, now) : this.evaluatedRow(outage, now));
    }
    return rows.sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt));
  });

  protected readonly rows = computed<ImpactRow[]>(() => {
    const filter = this.filter();
    if (filter === 'all') return this.everyRow();
    const now = new Date();
    return (this.items() ?? [])
      .filter((outage) => isFlagged(outage) && filterOf(outage) === filter)
      .map((outage) => this.flaggedRow(outage, now));
  });

  private flaggedRow(outage: OutageSummary, now: Date): ImpactRow {
    return {
      id: outage.change_group_id,
      link: ['/impact', outage.change_group_id],
      occurredAt: outage.occurred_at,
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
    const result = outcomeOf(change, outage, true, now.getTime(), this.detectionSince());
    const pill = outcomePill(result) ?? { label: 'Unknown', pill: 'off' };
    return {
      id: change.id,
      link: outage ? ['/impact', change.id] : ['/changes', change.id],
      occurredAt: change.occurred_at,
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
      status: outcomePill(result) ?? { label: 'Unknown', pill: 'off' },
      now: '–',
      confidence: '–',
    };
  }

  protected readonly subtitle = computed(() => {
    const items = this.items();
    if (items === null) return '';
    const flagged = items.filter(isFlagged).length;
    const range = RANGE_LABELS[this.time.range()];
    return `${plural(flagged, 'flagged change')} of ${plural(this.counts().all, 'change')} in ${range}`;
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
    const text = parts.join('; ');
    return `In this window, ${text}.`;
  });

  protected readonly emptyTitle = computed(() =>
    this.filter() === 'all'
      ? `No change in ${RANGE_LABELS[this.time.range()]}`
      : `No ${FILTER_LABELS[this.filter()].toLowerCase()} impact in ${RANGE_LABELS[this.time.range()]}`,
  );

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      const range = this.time.range();
      const historical = this.time.isHistorical();
      this.reload();
      untracked(() => {
        if (org && !historical) void this.load(org, range);
      });
    });
  }

  private async load(org: string, range: TimeRange): Promise<void> {
    const request = ++this.request;
    this.failed.set(false);
    this.items.set(null);
    try {
      const [page, changes] = await Promise.all([
        this.outages.list(org, { range, grade: 'all' }),
        // Without the change list, "All" falls back to the evaluated changes.
        this.overview.changes(org, range, null).then(
          (list) => list.items,
          () => null,
        ),
      ]);
      if (request !== this.request) return;
      this.changes.set(changes);
      this.items.set(page.items);
      this.feedback.set(page.feedback ?? {});
      this.detectionSince.set(page.detection_since);
    } catch {
      if (request === this.request) this.failed.set(true);
    }
  }

  protected show(filter: ImpactFilter): void {
    void this.router.navigate(['/impact'], {
      queryParams: { status: filter === 'all' ? null : filter },
      replaceUrl: true,
    });
  }

  private now(outage: OutageSummary, now: Date): string {
    if (outage.state === 'ongoing') {
      return outage.since
        ? `Ongoing for ${formatDuration(new Date(outage.since), now)}`
        : 'Ongoing';
    }
    return outage.since ? `Recovered ${this.clock.when(outage.since, now)}` : 'Recovered';
  }
}

function quietReason(
  outcome: string,
  why: string | null,
  outage: OutageSummary | undefined,
): string {
  switch (outcome) {
    case 'none':
      return outage
        ? `No drop in service at the ${plural(outage.sites, 'site')} it reached.`
        : 'No drop in service after it.';
    case 'watching':
      return 'Being watched: the verdict comes once the check window has passed.';
    case 'no_data':
      return 'Not enough traffic before and after it to compare.';
    case 'unmonitored':
      return `Not monitored: ${why ?? 'no site in its scope'}.`;
    default:
      return outage?.reason ?? 'The detection has nothing to say about this change.';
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
