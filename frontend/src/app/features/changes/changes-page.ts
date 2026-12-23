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

import { ChangeGroupService } from '../../core/change-group.service';
import { ClockService } from '../../core/clock.service';
import { formatCount, formatRelative } from '../../core/format';
import { freezeAt, FreezeService } from '../../core/freeze.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { dismissed, OutageSummary, outageTitle } from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import { TimeContextService, TimeRange } from '../../core/time-context.service';
import { UiStateService } from '../../core/ui-state.service';
import { appliesTo, ImpactBadge, impactBadge, typeLabel } from '../../shared/change-impact';
import { speaks, VerdictPill, verdictOf } from '../../shared/verdict';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { State } from '../../shared/status';
import { Seg } from '../../shared/seg';

/** Server-side paging keeps search and counts consistent across the full period. */
export const PAGE_SIZE = 100;

export type ChangeView = 'all' | 'impact';

/** One change as a row of the table. */
interface ChangeRow {
  id: string;
  at: string;
  time: string;
  title: string;
  appliesTo: string;
  actor: string;
  impact: ImpactBadge;
  /** Where the verdict leads: what the detection measured, when it evaluated the change. */
  impactLink: string[] | null;
  /** The detection's one-line reason, as the verdict's tooltip. */
  impactReason: string | null;
  /** The freeze the change was made in, if any. */
  freeze: string | null;
}

interface ChangeDay {
  key: string;
  label: string;
  rows: ChangeRow[];
}

const RANGE_WORDS: Record<TimeRange, string> = {
  '24h': 'in the last 24 hours',
  '7d': 'in the last 7 days',
  '30d': 'in the last 30 days',
};

@Component({
  selector: 'app-changes-page',
  imports: [RouterLink, SkeletonLines, PageHead, State, Seg, VerdictPill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './changes-page.html',
})
export class ChangesPage {
  private readonly router = inject(Router);
  protected readonly ui = inject(UiStateService);
  /** Rows drawn while the first page loads. */
  protected readonly skeletonRows = [0, 1, 2, 3, 4, 5, 6, 7];
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  protected readonly changeGroups = inject(ChangeGroupService);
  protected readonly clock = inject(ClockService);
  protected readonly time = inject(TimeContextService);
  private readonly freezes = inject(FreezeService);

  /** The freeze in effect now. Hidden while looking at a past instant, where "now" is not what the page shows. */
  protected readonly freeze = computed(() => {
    const active = this.time.isHistorical() ? null : this.freezes.active();
    if (!active) return null;
    return {
      name: active.name,
      note: active.note,
      until: this.clock.when(active.ends_at),
      changes:
        active.changes === 0
          ? 'No change has been made during it.'
          : `${plural(active.changes, 'change')} ${active.changes === 1 ? 'has' : 'have'} been made during it.`,
    };
  });

  /** `?group=<id>`: links written before the change detail had its own page. */
  readonly group = input<string>();
  readonly operation = input<string>();
  readonly section = input<string>();
  /** `?actor=<name>`: global search narrows the list to one person's changes. */
  readonly actor = input<string>();
  protected readonly viewOptions = [
    ['all', 'All'],
    ['impact', 'With impact'],
  ] as const;

  /** `?show=impact`: the Overview's Impact count links here. */
  readonly show = input<string>();

  protected readonly pageSize = PAGE_SIZE;
  protected readonly query = signal('');
  protected readonly skip = signal(0);
  protected readonly listError = signal(false);
  protected readonly reload = signal(0);
  private pagingScope = '';

  /** The flagged changes in the window, or null when the detection could not be read. */
  protected readonly flagged = signal<OutageSummary[] | null>([]);
  /** Every change the detection evaluated in the window, flagged or not: the Impact column's wording. */
  private readonly evaluated = signal<OutageSummary[]>([]);
  private readonly flaggedById = computed(
    () =>
      new Map(
        [...this.evaluated(), ...(this.flagged() ?? [])].map((outage) => [
          outage.change_group_id,
          outage,
        ]),
      ),
  );

  /** Impact is today's verdict, so a past instant offers only the full list. */
  protected readonly view = computed<ChangeView>(() =>
    this.show() === 'impact' && !this.time.isHistorical() ? 'impact' : 'all',
  );

  protected readonly actorFilter = computed(() => this.actor() ?? null);

  protected readonly ongoing = computed(() =>
    (this.flagged() ?? []).filter((o) => o.state === 'ongoing' && !dismissed(o)),
  );

  protected readonly rows = computed<ChangeRow[]>(() => {
    if (this.view() === 'impact') {
      const q = this.query().toLowerCase();
      return (this.flagged() ?? [])
        .filter((outage) => !this.actorFilter() || outage.actor === this.actorFilter())
        .filter((outage) => !q || matches(outage, q))
        .map((outage) => ({
          id: outage.change_group_id,
          at: outage.occurred_at,
          time: this.clock.time(outage.occurred_at),
          title: this.titleOf(outage),
          appliesTo: outage.affected_sites
            ? `${outage.affected_sites} of ${plural(outage.sites, 'site')} affected`
            : plural(outage.sites, 'site'),
          actor: outage.actor ?? 'Unattributed',
          impact: verdictOf(outage),
          impactLink: ['/impact', outage.change_group_id],
          impactReason: outage.reason,
          freeze: freezeAt(this.freezes.covering(), outage.occurred_at)?.name ?? null,
        }));
    }
    return this.changeGroups.items().map((group) => ({
      id: group.id,
      at: group.occurred_at,
      time: this.clock.time(group.occurred_at),
      title: group.title,
      appliesTo: appliesTo(group.devices_label),
      actor: group.actor ?? 'Unattributed',
      impact: impactBadge(group, this.flaggedById().get(group.id)),
      impactLink: speaks(this.flaggedById().get(group.id)) ? ['/impact', group.id] : null,
      impactReason: this.flaggedById().get(group.id)?.reason ?? null,
      freeze: freezeAt(this.freezes.covering(), group.occurred_at)?.name ?? null,
    }));
  });

  protected readonly days = computed<ChangeDay[]>(() => {
    const days: ChangeDay[] = [];
    for (const row of this.rows()) {
      const key = this.clock.dayKey(row.at);
      let day = days[days.length - 1];
      if (!day || day.key !== key) {
        day = { key, label: this.clock.dayHeading(row.at), rows: [] };
        days.push(day);
      }
      day.rows.push(row);
    }
    return days;
  });

  protected readonly total = computed(() =>
    this.view() === 'impact' ? this.rows().length : this.changeGroups.total(),
  );

  protected readonly subtitle = computed(() => {
    const total = this.total();
    const words = RANGE_WORDS[this.time.range()];
    if (this.view() === 'impact') {
      return `${plural(total, 'change')} with impact ${words}`;
    }
    return `${plural(total, 'change')} ${words}${this.filtered() ? ' matching the filter' : ''}`;
  });

  protected readonly footer = computed(() => {
    const shown = this.rows().length;
    if (!shown) return '';
    if (this.view() === 'impact') return `Showing ${formatCount(shown)}`;
    return `Showing ${formatCount(this.skip() + 1)} to ${formatCount(this.skip() + shown)} of ${formatCount(this.changeGroups.total())}`;
  });

  protected readonly filtered = computed(() => this.actorFilter() !== null || !!this.query());

  protected readonly emptyTitle = computed(() => {
    const organization = this.organizations.selected();
    if (this.view() === 'impact' && this.flagged() === null) return 'Impact could not be read';
    if (this.filtered()) return 'No matching changes';
    if (organization && organization.status !== 'verified')
      return `No snapshot yet for ${organization.name}`;
    return this.view() === 'impact' ? 'No change had an impact' : 'No changes in this period';
  });

  protected readonly emptyBody = computed(() => {
    const organization = this.organizations.selected();
    if (this.view() === 'impact' && this.flagged() === null) {
      return 'The outage detection did not answer. Try again, or show all changes.';
    }
    if (this.filtered()) return 'Try a different search or clear the filters.';
    if (organization && organization.status !== 'verified') {
      return 'Its Mist token has not been verified and no first snapshot has run yet. History and monitoring begin after the first snapshot.';
    }
    return this.view() === 'impact'
      ? `The outage detection flagged no change ${RANGE_WORDS[this.time.range()]}.`
      : `Nothing was changed ${RANGE_WORDS[this.time.range()]}.`;
  });

  constructor() {
    // Links from before the change detail had a page of its own.
    effect(() => {
      const id = this.group();
      if (!id) return;
      const operation = this.operation();
      untracked(() =>
        this.router.navigate(['/changes', id], {
          queryParams: operation ? { operation } : {},
          replaceUrl: true,
        }),
      );
    });

    effect((cleanup) => {
      const organizationId = this.organizations.selected()?.id;
      const range = this.time.range();
      const actor = this.actorFilter();
      const asOf = this.time.asOf();
      const q = this.query();
      const view = this.view();
      const scope = JSON.stringify([organizationId, range, actor, asOf]);
      if (scope !== this.pagingScope) {
        this.pagingScope = scope;
        this.skip.set(0);
      }
      const skip = this.skip();
      this.reload();
      const controller = new AbortController();
      cleanup(() => controller.abort());
      if (!organizationId || this.group()) return;
      untracked(() => {
        this.listError.set(false);
        if (view === 'all') {
          void this.ui
            .track(
              'Loading changes',
              () =>
                this.changeGroups.list(organizationId, {
                  range,
                  severity: 'any',
                  actor: actor ?? undefined,
                  asOf,
                  limit: PAGE_SIZE,
                  q,
                  skip,
                }),
              controller.signal,
            )
            .then((result) => {
              if (!controller.signal.aborted) this.listError.set(!result);
            });
        }
      });
    });

    // The flagged changes colour the Impact column and fill the "With impact" view.
    effect((cleanup) => {
      const organizationId = this.organizations.selected()?.id;
      const range = this.time.range();
      const historical = this.time.isHistorical();
      const view = this.view();
      this.reload();
      let live = true;
      cleanup(() => (live = false));
      untracked(() => {
        this.flagged.set([]);
        this.evaluated.set([]);
      });
      if (!organizationId || historical) return;
      // Changes the detection cleared or could not measure say so too; without this read they keep the older wording.
      if (view === 'all')
        this.outages.list(organizationId, { range, grade: 'all' }).then(
          (page) => live && this.evaluated.set(page.items),
          () => undefined,
        );
      const read = this.outages.attention(organizationId, range).then(
        (page) => live && this.flagged.set(page.items),
        () => live && this.flagged.set(null),
      );
      if (view === 'impact') void untracked(() => this.ui.track('Loading changes', () => read));
    });
  }

  protected readonly verdict = verdictOf;

  protected search(value: string): void {
    this.skip.set(0);
    this.query.set(value.trim());
  }

  protected showView(view: ChangeView): void {
    void this.router.navigate([], {
      queryParams: { show: view === 'impact' ? 'impact' : null },
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  }

  protected clearActor(): void {
    void this.router.navigate([], {
      queryParams: { actor: null },
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  }

  protected page(direction: 1 | -1): void {
    this.skip.set(Math.max(0, this.skip() + direction * PAGE_SIZE));
  }

  /** The change's own title when the list holds it, else the flagged objects. */
  protected titleOf(outage: OutageSummary): string {
    return (
      this.changeGroups.items().find((g) => g.id === outage.change_group_id)?.title ??
      outageTitle(outage, typeLabel)
    );
  }

  protected since(outage: OutageSummary): string {
    return outage.since
      ? `Ongoing for ${formatRelative(new Date(outage.since)).replace(/ ago$/, '')}`
      : 'Ongoing';
  }
}

function matches(outage: OutageSummary, q: string): boolean {
  return [
    outageTitle(outage, typeLabel),
    outage.actor ?? '',
    outage.audit_id,
    ...outage.objects.map((o) => o.object_name),
  ].some((value) => value.toLowerCase().includes(q));
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}
