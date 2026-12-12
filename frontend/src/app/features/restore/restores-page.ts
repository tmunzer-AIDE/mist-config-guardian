import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { ClockService } from '../../core/clock.service';
import { formatCount } from '../../core/format';
import { OrganizationContextService } from '../../core/organization-context.service';
import { typeLabel } from '../../shared/change-impact';
import { RestoreDialogService } from './restore-dialog.service';
import { BundleOperation, restorePill, restoreSubject } from './restore.model';
import { RestoreService } from './restore.service';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { Pill } from '../../shared/status';

/** The API's largest page. */
export const RESTORE_PAGE_SIZE = 100;

interface RestoreRow {
  id: string;
  title: string;
  sub: string;
  pill: { label: string; tone: string };
  objects: string;
  when: string;
  by: string;
}

/**
 * Restores: every restore planned or run for the organization, newest first.
 * A restore starts from a change or a version; this is where one is followed,
 * continued, approved or undone.
 */
@Component({
  selector: 'app-restores-page',
  imports: [RouterLink, SkeletonLines, PageHead, Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './restores-page.html',
})
export class RestoresPage {
  private readonly api = inject(RestoreService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly dialog = inject(RestoreDialogService);
  protected readonly clock = inject(ClockService);

  protected readonly pageSize = RESTORE_PAGE_SIZE;
  protected readonly skip = signal(0);
  protected readonly items = signal<BundleOperation[] | null>(null);
  protected readonly total = signal(0);
  protected readonly failed = signal(false);
  protected readonly showReplaced = signal(false);
  protected readonly reload = signal(0);
  private request = 0;

  /** Drafts a backup replaced: kept for the record, hidden unless asked for. */
  protected readonly replaced = computed(
    () => (this.items() ?? []).filter((item) => item.status === 'superseded').length,
  );

  protected readonly rows = computed<RestoreRow[]>(() =>
    (this.items() ?? [])
      .filter((item) => this.showReplaced() || item.status !== 'superseded')
      .map((item) => {
        const instant = item.bundle?.instant;
        const count = item.actions.length;
        return {
          id: item.id,
          title: restoreSubject(item, typeLabel),
          sub: instant
            ? `As it was ${this.clock.when(instant)}`
            : 'Reverses what a restore applied',
          pill: restorePill(item),
          objects: `${formatCount(count)} ${count === 1 ? 'object' : 'objects'}`,
          when: this.clock.when(item.created_at),
          by: item.credential_actor ?? item.approval?.requested_by_email ?? '',
        };
      }),
  );

  protected readonly waiting = computed(
    () =>
      (this.items() ?? []).filter(
        (item) => item.status === 'planned' && item.approval?.status === 'pending',
      ).length,
  );

  protected readonly footer = computed(() => {
    const total = this.total();
    if (!total) return '';
    const first = this.skip() + 1;
    const last = Math.min(this.skip() + this.pageSize, total);
    return total > this.pageSize
      ? `${first} to ${last} of ${formatCount(total)}`
      : `${formatCount(total)} ${total === 1 ? 'restore' : 'restores'}`;
  });

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      const skip = this.skip();
      this.reload();
      this.dialog.changed();
      untracked(() => {
        if (org) void this.load(org, skip);
      });
    });
  }

  private async load(org: string, skip: number): Promise<void> {
    const request = ++this.request;
    this.failed.set(false);
    try {
      const page = await this.api.list(org, skip, this.pageSize);
      if (request !== this.request) return;
      this.items.set(page.items as BundleOperation[]);
      this.total.set(page.total);
    } catch {
      if (request !== this.request) return;
      this.failed.set(true);
      this.items.set(this.items() ?? []);
    }
  }

  protected page(direction: 1 | -1): void {
    this.skip.update((skip) => Math.max(0, skip + direction * this.pageSize));
  }
}
