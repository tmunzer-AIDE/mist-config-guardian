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
import { TimeContextService, TimeRange } from '../../core/time-context.service';
import { typeLabel } from '../../shared/change-impact';
import { confidence, statusPill } from './impact-labels';
import { SkeletonLines } from '../../shared/skeleton-lines';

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

function filterOf(outage: OutageSummary): Exclude<ImpactFilter, 'all'> {
  if (dismissed(outage)) return 'not_related';
  return outage.state === 'ongoing' ? 'ongoing' : 'recovered';
}

/**
 * Impact: the changes the outage detection linked to a drop in service, one
 * row per change, ongoing or recovered, with what people said of them.
 */
@Component({
  selector: 'app-impact-list-page',
  imports: [RouterLink, SkeletonLines],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'page-flow' },
  templateUrl: './impact-list-page.html',
})
export class ImpactListPage {
  private readonly router = inject(Router);
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  protected readonly time = inject(TimeContextService);
  protected readonly clock = inject(ClockService);

  /** `?status=` the filter in the address. */
  readonly status = input<string>();

  protected readonly filters = FILTERS;
  protected readonly filterLabels = FILTER_LABELS;
  protected readonly items = signal<OutageSummary[] | null>(null);
  private readonly feedback = signal<OutageFeedbackSummary>({});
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
    for (const outage of this.items() ?? []) {
      counts[filterOf(outage)] += 1;
      counts.all += 1;
    }
    return counts;
  });

  protected readonly rows = computed<ImpactRow[]>(() => {
    const filter = this.filter();
    const now = new Date();
    return (this.items() ?? [])
      .filter((outage) => filter === 'all' || filterOf(outage) === filter)
      .map((outage) => ({
        id: outage.change_group_id,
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
      }));
  });

  protected readonly subtitle = computed(() => {
    const items = this.items();
    if (items === null) return '';
    return `${plural(items.length, 'flagged change')} in ${RANGE_LABELS[this.time.range()]}`;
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
      ? `No change was linked to an outage in ${RANGE_LABELS[this.time.range()]}`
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
      const page = await this.outages.list(org, { range });
      if (request !== this.request) return;
      this.items.set(page.items);
      this.feedback.set(page.feedback ?? {});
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
