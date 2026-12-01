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
import { RestoreDialogService } from '../restore/restore-dialog.service';
import { formatCount, formatRelative } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { OutageDetail, OutageSite } from '../../core/outage.model';
import { OutageService } from '../../core/outage.service';
import { TimeContextService } from '../../core/time-context.service';
import { UiStateService } from '../../core/ui-state.service';
import { appliesTo, impactBadge, sentence } from '../../shared/change-impact';
import { GuardianBadge } from '../../shared/guardian-badge';
import { ChangeConfiguration } from './change-configuration';
import { ChangeImpact } from './change-impact';
import { GuardianPanel } from './guardian-panel';

/** How each source of a change reads in the details. */
const SOURCES: Record<string, string> = {
  webhook: 'Mist audit webhook',
  reconcile: 'Periodic full check',
  restore: 'A restore from this service',
  snapshot: 'Snapshot',
};

/** How the outage detection's grades read at one site. */
const GRADES: Record<string, string> = {
  likely: 'Likely caused an outage',
  possibly: 'Possibly caused an outage',
  expected_effect: 'Expected effect',
  unrelated: 'Effect not related',
  no_impact: 'No impact detected',
  not_enough_data: 'Not enough data',
  not_monitored: 'Not monitored',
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
}

@Component({
  selector: 'app-change-detail-page',
  imports: [RouterLink, ChangeConfiguration, ChangeImpact, GuardianPanel, GuardianBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'page-flow' },
  templateUrl: './change-detail-page.html',
  styleUrl: './change-detail-page.scss',
})
export class ChangeDetailPage {
  private readonly router = inject(Router);
  private readonly ui = inject(UiStateService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly outages = inject(OutageService);
  protected readonly changeGroups = inject(ChangeGroupService);
  protected readonly clock = inject(ClockService);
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
          : `Recovered${outage.since ? ` ${this.clock.when(outage.since)}` : ''}. Every check has cleared.`;
    } else if (detail.impact_known === false) {
      headline = 'Impact is not shown for a past instant.';
      explanation = 'Return to now to see what the change did.';
    } else if (outage && outage.status === 'active') {
      headline = 'The outage detection is still checking the sites this change reached.';
      explanation = `${plural(outage.sites, 'site')} under watch.`;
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
        devices: verdict.devices,
        unmonitored: 0,
        ...this.siteResult(verdict, []),
      });
    }
    return rows;
  });

  /** Devices the older per-device monitoring measured; the outage detection replaces it. */
  protected readonly measured = computed(() =>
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
            () => undefined,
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
    void this.router.navigate(['/history'], {
      queryParams: {
        object: object.logical_object_id,
        a: object.before_version_id,
        b: object.after_version_id,
        fromChange: this.id(),
      },
    });
  }

  private siteResult(
    verdict: OutageSite | undefined,
    severities: string[],
  ): Pick<SiteRow, 'result' | 'pill' | 'note'> {
    if (verdict) {
      const ongoing = verdict.flagged && !verdict.recovered_at;
      if (verdict.flagged) {
        return {
          result: ongoing ? 'Impact · ongoing' : 'Impact · recovered',
          pill: ongoing ? 'p-red' : 'p-amber',
          note: verdict.reason ?? '',
        };
      }
      if (verdict.status !== 'final' && !verdict.grade) {
        return {
          result: 'Checking',
          pill: 'p-blue',
          note: verdict.next_check_at
            ? `Next check ${formatRelative(new Date(verdict.next_check_at)).replace(' ago', '')}`
            : '',
        };
      }
      return {
        result: GRADES[verdict.grade ?? ''] ?? 'Not evaluated',
        pill: null,
        note: verdict.reason ?? '',
      };
    }
    if (this.detail()?.impact_known === false)
      return { result: 'Not shown for a past instant', pill: null, note: '' };
    if (severities.includes('critical'))
      return { result: 'Critical impact', pill: 'p-red', note: '' };
    if (severities.includes('warning')) return { result: 'Warning', pill: 'p-amber', note: '' };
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
        return item ? { id, title: item.title, when: this.clock.when(item.occurred_at) } : null;
      }),
    );
    if (!signal.aborted) this.around.set(rows.filter((row) => row !== null));
  }

  protected readonly sentence = sentence;

  /**
   * Revert: each object the change touched, as it was just before the change.
   * The instant is one millisecond before the change, so the version it
   * replaced is the one restored.
   */
  protected revert(): void {
    const change = this.detail();
    if (!change || !this.canRevert()) return;
    const before = new Date(Date.parse(change.occurred_at) - 1).toISOString();
    const by = change.actor ? ` by ${change.actor}` : '';
    this.restoreDialog.open({
      kind: 'restore',
      choices: change.changed_objects.map((object) => {
        const deleted = object.event === 'delete' || object.event === 'deleted';
        return {
          logical_object_id: object.logical_object_id,
          object_type: object.object_type,
          name: object.object_name,
          at: before,
          context: `${deleted ? 'Deleted' : 'Changed'} ${this.clock.when(change.occurred_at)}${by}. Restores it as it was just before.`,
          unavailable: object.before_version_id
            ? undefined
            : 'This change created it, and a restore does not delete objects. Delete it in Mist if it should go.',
        };
      }),
    });
  }
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? '' : 's'}`;
}
