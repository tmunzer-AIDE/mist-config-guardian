import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Router, RouterLink } from '@angular/router';

import { ChangedObject, ChangeGroupDetail } from '../../core/change-group.model';
import { ChangeGroupService } from '../../core/change-group.service';
import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { freezeAt, FreezeService } from '../../core/freeze.service';
import { RestoreDialogService, revertChoices } from '../restore/restore-dialog.service';
import { formatCount, formatRelative } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { dismissed, OutageDetail, OutageSite, unresolvedSite } from '../../core/outage.model';
import { speaks, VerdictPill, verdictOf } from '../../shared/verdict';
import { OutageService } from '../../core/outage.service';
import { TimeContextService } from '../../core/time-context.service';
import { UiStateService } from '../../core/ui-state.service';
import { appliesTo, impactBadge, sentence } from '../../shared/change-impact';
import { GuardianBadge } from '../../shared/guardian-badge';
import { ChangeConfiguration } from './change-configuration';
import { ChangeImpact } from './change-impact';
import { GuardianPanel } from './guardian-panel';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { PageActions } from '../../shared/page-head';
import { State } from '../../shared/status';

/** How each source of a change reads in the details. */
const SOURCES: Record<string, string> = {
  webhook: 'Mist audit webhook',
  reconcile: 'Periodic full check',
  restore: 'A restore from this service',
  snapshot: 'Snapshot',
};

/** One site the change reached, as the "Where it applies" table shows it. */
interface SiteRow {
  id: string;
  name: string;
  devices: number;
  unmonitored: number;
  result: string;
  pill: string | null;
  note: string;
  /** The outage detection graded this site, so its result links to what was measured. */
  evaluated: boolean;
}

@Component({
  selector: 'app-change-detail-page',
  imports: [
    RouterLink,
    ChangeConfiguration,
    ChangeImpact,
    GuardianPanel,
    GuardianBadge,
    SkeletonLines, PageHead, PageActions, State, VerdictPill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './change-detail-page.html',
})
export class ChangeDetailPage {
  private readonly router = inject(Router);
  private readonly ui = inject(UiStateService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  protected readonly changeGroups = inject(ChangeGroupService);
  protected readonly clock = inject(ClockService);
  private readonly freezes = inject(FreezeService);
  protected readonly time = inject(TimeContextService);
  private readonly auth = inject(AuthService);
  private readonly restoreDialog = inject(RestoreDialogService);

  /** Operators can restore, and only at the present: a past view writes nothing. */
  protected readonly canRevert = computed(
    () =>
      this.auth.can('operator') &&
      !this.time.isHistorical() &&
      (this.detail()?.changed_objects.length ?? 0) > 0,
  );

  /** The change, from the route. */
  readonly id = input.required<string>();

  protected readonly detailError = signal<'missing' | 'failed' | null>(null);
  protected readonly outage = signal<OutageDetail | null>(null);
  /** The detection did not answer: the page then says so instead of wording the older monitoring as its verdict. */
  protected readonly outageFailed = signal(false);
  protected readonly around = signal<{ id: string; title: string; when: string }[]>([]);
  protected readonly reload = signal(0);
  private scope = new AbortController();
  /** The organization the change was opened under: another one has no such change. */
  private openedUnder: string | null = null;

  protected readonly detail = computed<ChangeGroupDetail | null>(() => {
    const value = this.changeGroups.detail();
    return value?.id === this.id() ? value : null;
  });

  protected readonly byline = computed(() => {
    const detail = this.detail();
    if (!detail) return '';
    const parts = [detail.actor ?? 'Unattributed', this.clock.when(detail.occurred_at)];
    if (detail.method) parts.push(`via ${detail.method}`);
    parts.push(appliesTo(detail.devices_label));
    return parts.join(' · ');
  });

  protected readonly impact = computed(() => {
    const detail = this.detail();
    if (!detail) return null;
    const outage = this.outage();
    const badge = impactBadge(detail, outage);
    let headline: string;
    let explanation: string;
    if (outage && badge.incident) {
      headline = outage.reason ?? 'The outage detection flagged an effect after this change.';
      explanation =
        outage.state === 'ongoing'
          ? `Ongoing at ${plural(outage.affected_sites || outage.sites, 'site')}${outage.since ? `, since ${this.clock.when(outage.since)}` : ''}.`
          : outage.state === 'unresolved' ? 'Monitoring ended without enough evidence to confirm recovery.'
          : `Recovered${outage.since ? ` ${this.clock.when(outage.since)}` : ''}. Every check has cleared.`;
    } else if (detail.impact_known === false) {
      headline = 'Impact is not shown for a past instant.';
      explanation = 'Return to now to see what the change did.';
    } else if (outage && outage.status === 'active' && !outage.grade) {
      headline = 'The outage detection is still checking the sites this change reached.';
      explanation = `${plural(outage.sites, 'site')} under watch.`;
    } else if (outage && speaks(outage)) {
      // Cleared, dismissed, withdrawn or not measured: the detection's own reason, not the older monitoring's.
      headline = outage.reason ?? `${badge.label}.`;
      explanation = dismissed(outage)
        ? `${plural(outage.feedback.not_related, 'person')} said this change did not cause it.`
        : outage.state === 'withdrawn'
          ? 'The detection flagged this change, then took the flag back.'
          : outage.status === 'active'
            ? 'Checks are still running; this can change.'
            : `Checked at ${plural(outage.sites, 'site')}.`;
    } else {
      headline = badge.label + '.';
      explanation =
        detail.deterministic_assessment ??
        'Nothing measured after this change points to an effect on the network.';
    }
    return { badge, headline, explanation };
  });

  protected readonly facts = computed(() => {
    const detail = this.detail();
    if (!detail) return [];
    const facts = [
      { label: 'Admin', value: detail.actor ?? 'Unattributed', mono: false },
      { label: 'Time', value: this.clock.dateTime(detail.occurred_at), mono: false },
      { label: 'Captured by', value: SOURCES[detail.source] ?? detail.source, mono: false },
    ];
    const freeze = freezeAt(this.freezes.covering(), detail.occurred_at);
    if (freeze) facts.push({ label: 'Freeze', value: `Made during ${freeze.name}`, mono: false });
    if (detail.method) facts.push({ label: 'Method', value: detail.method, mono: false });
    facts.push(
      { label: 'Objects', value: formatCount(detail.object_count), mono: false },
      { label: 'Devices', value: formatCount(detail.device_count), mono: false },
      { label: 'Audit ID', value: detail.audit_id, mono: true },
    );
    return facts;
  });

  protected readonly sites = computed<SiteRow[]>(() => {
    const detail = this.detail();
    if (!detail) return [];
    const evaluated = new Map(
      (this.outage()?.site_details ?? []).map((site) => [site.site_id, site]),
    );
    const rows: SiteRow[] = (detail.site_impacts ?? []).map((site) => {
      const verdict = evaluated.get(site.site_id);
      evaluated.delete(site.site_id);
      return {
        id: site.site_id,
        name: site.site_name,
        devices: site.devices.length + site.unmonitored_devices.length,
        unmonitored: site.unmonitored_devices.length,
        evaluated: !!verdict,
        ...this.siteResult(
          verdict,
          site.devices.map((d) => d.severity),
        ),
      };
    });
    for (const verdict of evaluated.values()) {
      rows.push({
        id: verdict.site_id,
        name: verdict.site_name,
        devices: verdict.devices.length,
        unmonitored: 0,
        evaluated: true,
        ...this.siteResult(verdict, []),
      });
    }
    return rows;
  });

  /** The detection has a verdict to open. */
  protected readonly evaluated = computed(() => speaks(this.outage()));

  /** Devices the older per-device monitoring measured; the outage detection replaces it. */
  protected readonly measured = computed(
    () =>
      !speaks(this.outage()) &&
      (this.detail()?.site_impacts ?? []).some((site) => site.devices.length > 0),
  );

  protected readonly guardian = computed(
    () => !this.time.isHistorical() && !!this.detail()?.guardian,
  );

  /** The changes either side of this one in the list the person came from. */
  protected readonly neighbours = computed(() => {
    const items = this.changeGroups.items();
    const index = items.findIndex((item) => item.id === this.id());
    if (index < 0) return null;
    return { newer: items[index - 1]?.id ?? null, older: items[index + 1]?.id ?? null };
  });

  constructor() {
    effect(() => {
      const organizationId = this.organizations.selected()?.id;
      const id = this.id();
      const asOf = this.time.asOf();
      this.reload();
      if (!organizationId) return;
      untracked(() => {
        if (this.openedUnder !== null && this.openedUnder !== organizationId) {
          // The change belongs to the organization it was opened under.
          void this.router.navigate(['/changes']);
          return;
        }
        this.openedUnder = organizationId;
        this.scope.abort();
        this.scope = new AbortController();
        const signal = this.scope.signal;
        this.detailError.set(null);
        this.outage.set(null);
        this.outageFailed.set(false);
        this.around.set([]);
        this.changeGroups.clearDetail();
        void this.ui
          .track('Loading the change', () => this.read(organizationId, id, asOf), signal)
          .then((detail) => {
            if (signal.aborted) return;
            if (!detail) {
              this.detailError.set(this.missing ? 'missing' : 'failed');
              return;
            }
            void this.loadAround(organizationId, detail, asOf, signal);
          });
        if (!asOf) {
          this.outages.detail(organizationId, id).then(
            (outage) => !signal.aborted && this.outage.set(outage),
            () => !signal.aborted && this.outageFailed.set(true),
          );
        }
      });
    });
    inject(DestroyRef).onDestroy(() => this.scope.abort());
  }

  /** Set when the read answered 404: no such change, or not made yet at the instant viewed. */
  private missing = false;

  private async read(
    organizationId: string,
    id: string,
    asOf: Date | null,
  ): Promise<ChangeGroupDetail | null> {
    this.missing = false;
    try {
      return await this.changeGroups.load(organizationId, id, asOf);
    } catch (error) {
      if (error instanceof HttpErrorResponse && error.status === 404) {
        this.missing = true;
        return null;
      }
      throw error;
    }
  }

  protected compare(object: ChangedObject): void {
    void this.router.navigate(['/configuration'], {
      queryParams: {
        object: object.logical_object_id,
        version: object.before_version_id,
        compare: object.after_version_id,
      },
    });
  }

  private siteResult(
    verdict: OutageSite | undefined,
    severities: string[],
  ): Pick<SiteRow, 'result' | 'pill' | 'note'> {
    if (verdict) {
      if (verdict.status !== 'final' && !verdict.grade && !verdict.flagged) {
        return {
          result: 'Checking',
          pill: 'run',
          note: verdict.next_check_at
            ? `Next check ${formatRelative(new Date(verdict.next_check_at)).replace(' ago', '')}`
            : '',
        };
      }
      const open = !!verdict.flagged && !verdict.recovered_at;
      const worded = verdictOf({
        grade: verdict.grade,
        flagged: verdict.flagged,
        state: verdict.flagged
          ? open
            ? unresolvedSite(verdict) ? 'unresolved' : 'ongoing'
            : 'recovered'
          : verdict.withdrawn ? 'withdrawn' : null,
        status: verdict.status === 'final' ? 'final' : 'active',
        feedback: this.outage()?.feedback ?? { related: 0, not_related: 0, mine: null },
      });
      return {
        result: worded.label,
        pill: worded.incident ? worded.pill : null,
        note: verdict.reason ?? '',
      };
    }
    if (this.detail()?.impact_known === false)
      return { result: 'Not shown for a past instant', pill: null, note: '' };
    if (severities.includes('critical'))
      return { result: 'Critical impact', pill: 'bad', note: '' };
    if (severities.includes('warning')) return { result: 'Warning', pill: 'warn', note: '' };
    if (!severities.length) return { result: 'Not monitored', pill: null, note: '' };
    return { result: 'No impact detected', pill: null, note: '' };
  }

  private async loadAround(
    organizationId: string,
    detail: ChangeGroupDetail,
    asOf: Date | null,
    signal: AbortSignal,
  ): Promise<void> {
    const known = new Map(this.changeGroups.items().map((item) => [item.id, item]));
    const ids = detail.competing_change_group_ids.slice(0, 5);
    const rows = await Promise.all(
      ids.map(async (id) => {
        const item =
          known.get(id) ??
          (await this.changeGroups.peek(organizationId, id, asOf).catch(() => null));
        return item ? { id, title: item.title, when: this.clock.stamp(item.occurred_at) } : null;
      }),
    );
    if (!signal.aborted) this.around.set(rows.filter((row) => row !== null));
  }

  protected readonly sentence = sentence;

  /** Revert: each object the change touched, as it was just before the change. */
  protected revert(): void {
    const change = this.detail();
    if (!change || !this.canRevert()) return;
    this.restoreDialog.open({
      kind: 'restore',
      choices: revertChoices(change, (value) => this.clock.when(value)),
    });
  }
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}
