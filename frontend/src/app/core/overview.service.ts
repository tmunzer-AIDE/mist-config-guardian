import { HttpClient, HttpParams } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { orgPath } from './api';
import { dismissed } from './outage.model';
import { OutageService } from './outage.service';
import { ScopedState } from './scoped-state';
import { ChangeGroupPage, ChangeGroupSummary } from './change-group.model';
import { TimeRange } from './time-context.service';
import { GuardianFeedCounts } from './guardian.model';

export type SafetyNetStatus = 'ok' | 'warn' | 'crit';

/** One line in the Overview "safety net" card. */
export interface SafetyNetItem {
  key: 'backup' | 'webhook' | 'reconciliation' | 'credential';
  label: string;
  status: SafetyNetStatus;
  detail: string;
}

export interface PendingApproval {
  id: string;
  restore_operation_id: string;
  title: string;
  detail: string;
  requested_by_email: string;
  requested_at: string;
}

export interface FailedRestore {
  id: string;
  title: string;
  detail: string;
  failed_at: string;
  compensation_available: boolean;
}

export interface OverviewCounts {
  impact_source?: 'legacy' | null;
  change_groups: number;
  /** Changes in the window of the same length just before this one. */
  previous_change_groups?: number;
  impacting: number;
  mine: number;
  unrecovered: number;
  pending_approvals: number;
  failed_restores: number;
}

export interface OrganizationOverview {
  generated_at: string;
  range_start: string;
  range_end: string;
  counts: OverviewCounts;
  change_groups: ChangeGroupSummary[];
  safety_net: SafetyNetItem[];
  reconciliation_note?: {
    id: string;
    at: string;
    created_versions: number;
    deleted_objects: number;
  };
  pending_approvals: PendingApproval[];
  failed_restores: FailedRestore[];
  latest_snapshot_at: string | null;
  latest_snapshot_objects: number | null;
  /** Built as of a past instant: the feed is historical and the live sections are empty. */
  historical?: boolean;
  /** One Guardian bucket per returned feed row, or null when no row carries a projection. */
  guardian_feed_counts?: GuardianFeedCounts | null;
}

/** The most changes the change list serves in one page. */
export const CHANGE_CAP = 500;

/** What an Overview read describes: one organization, over one window, ending at one instant. */
function scopeKey(organizationId: string, range: TimeRange, asOf: Date | null): string {
  return `${organizationId}|${range}|${asOf?.toISOString() ?? 'now'}`;
}

/** The Overview page's purpose-built read model, plus the shell's nav badge. */
@Injectable({ providedIn: 'root' })
export class OverviewService {
  private readonly http = inject(HttpClient);
  private readonly outages = inject(OutageService);

  readonly overview = signal<OrganizationOverview | null>(null);
  /**
   * Changes the outage detection flags as ongoing in the window: the Impact
   * badge in the menu. It counts the same rows the Impact list shows under
   * "Ongoing", so the two never disagree.
   */
  readonly ongoing = signal(0);

  /**
   * The read model and the badge each describe one scope at a time, and are
   * written by different requests: the full read fills both, while the shell
   * reads counts alone. Both follow the same rule — see `ScopedState` — and
   * they keep it separately, because a badge cleared on a scrub says nothing
   * about the model, and a model replaced on a page change says nothing about
   * the badge.
   */
  private readonly model = new ScopedState();
  private readonly badge = new ScopedState();

  async load(
    organizationId: string,
    range: TimeRange,
    asOf: Date | null = null,
  ): Promise<OrganizationOverview> {
    const scope = scopeKey(organizationId, range, asOf);
    // A replacement, not a refresh. What is on screen describes another
    // organization, window or instant, and the shell only hides it while the
    // read is in flight: after a failure the skeleton goes and it would be
    // visible again — today's safety net, approvals and failed restores
    // sitting under a historical banner. A refresh of the same scope keeps its
    // last good model, which a failure does not invalidate.
    const replacing = this.model.current !== scope;
    const modelClaim = this.model.claim(scope);
    if (replacing) {
      this.overview.set(null);
    }
    let params = new HttpParams().set('range', range);
    if (asOf) {
      params = params.set('as_of', asOf.toISOString());
    }
    const response = await firstValueFrom(
      this.http.get<OrganizationOverview>(orgPath(organizationId, '/overview'), { params }),
    );
    if (this.model.accepts(modelClaim)) {
      this.overview.set(response);
    }
    return response;
  }

  /**
   * Forget the change badge without touching the Overview's own read model.
   *
   * The count is an outcome for one organization, range and instant. When any
   * of those move it stops describing what is on screen, and a slow or hanging
   * re-read would otherwise leave it asserting harm that belongs elsewhere.
   */
  clearBadge(): void {
    this.badge.invalidate();
    this.ongoing.set(0);
  }

  /**
   * Read the Impact badge: the changes flagged ongoing in the window.
   *
   * It takes the same range as the Impact list, so clicking through shows the
   * same number. An outage is today's knowledge, so a past instant has no
   * badge rather than one claiming that nothing went wrong then.
   */
  async loadBadges(
    organizationId: string,
    range: TimeRange,
    asOf: Date | null = null,
  ): Promise<void> {
    const claim = this.badge.claim(scopeKey(organizationId, range, asOf));
    if (asOf) {
      if (this.badge.accepts(claim)) this.ongoing.set(0);
      return;
    }
    try {
      const page = await this.outages.attention(organizationId, range);
      if (this.badge.accepts(claim)) {
        this.ongoing.set(
          page.items.filter((outage) => outage.state === 'ongoing' && !dismissed(outage)).length,
        );
      }
    } catch {
      // A failed read says nothing about the count, so it writes nothing and
      // does not count as a newer reading. The badge is zeroed when the scope
      // it described goes, not when a read for the current scope fails.
    }
  }

  /**
   * Every change in the window, newest first, up to the 500 the list serves at
   * once: what the timeline and the rankings are drawn from. The as-of instant
   * travels in the query, as the Overview's own read sends it.
   */
  changes(organizationId: string, range: TimeRange, asOf: Date | null): Promise<ChangeGroupPage> {
    let params = new HttpParams()
      .set('range', range)
      .set('severity', 'any')
      .set('limit', CHANGE_CAP);
    if (asOf) params = params.set('as_of', asOf.toISOString());
    return firstValueFrom(
      this.http.get<ChangeGroupPage>(orgPath(organizationId, '/change-groups'), { params }),
    );
  }

  /** Take failed restores off the Overview for everyone. The restores themselves are kept. */
  async dismissRestores(organizationId: string, operationIds: string[]): Promise<void> {
    await Promise.all(
      operationIds.map((id) =>
        firstValueFrom(this.http.post(orgPath(organizationId, `/restores/${id}/dismissal`), {})),
      ),
    );
  }

  reset(): void {
    this.model.invalidate();
    this.overview.set(null);
    this.clearBadge();
  }
}
