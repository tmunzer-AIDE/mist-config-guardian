import { HttpErrorResponse } from '@angular/common/http';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  output,
  signal,
} from '@angular/core';

import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { FreezeService, FreezeWindow } from '../../core/freeze.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { ConfirmRequest } from './settings-dialogs';
import { Pill } from '../../shared/status';

interface Form {
  /** Null for a freeze that is being declared. */
  id: string | null;
  name: string;
  note: string;
  /** Both as a date-and-time field holds them, in the account's zone. */
  from: string;
  to: string;
  allOrganizations: boolean;
  organizations: string[];
}

const HOUR = 3_600_000;

/**
 * The change freezes panel: periods when nothing should change.
 *
 * A freeze is watched, not enforced: Guardian does not sit between an
 * administrator and Mist, so it tells who changed what, and cannot stop it.
 */
@Component({
  imports: [Pill],
  selector: 'app-freeze-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './freeze-tab.html',
})
export class FreezeTab {
  private readonly freezes = inject(FreezeService);
  private readonly auth = inject(AuthService);
  private readonly organizationContext = inject(OrganizationContextService);
  protected readonly clock = inject(ClockService);

  readonly confirmRequested = output<ConfirmRequest>();

  protected readonly canManage = computed(() => {
    this.auth.user();
    return this.auth.can('administrator');
  });
  protected readonly organizations = this.organizationContext.all;

  protected readonly form = signal<Form | null>(null);
  protected readonly saving = signal(false);
  protected readonly notice = signal('');
  protected readonly error = signal('');

  protected readonly rows = computed(() => {
    const names = new Map(this.organizations().map((o) => [o.id, o.name]));
    return (this.freezes.list() ?? []).map((window) => ({
      window,
      period: `${this.moment(window.starts_at)} to ${this.moment(window.ends_at)}`,
      covers:
        window.organization_ids.length === 0
          ? 'Every organization'
          : window.organization_ids
              .map((id) => names.get(id) ?? 'A removed organization')
              .join(', '),
      ...describe(window),
    }));
  });

  protected readonly formProblem = computed(() => {
    const form = this.form();
    if (!form) return '';
    if (!form.name.trim()) return 'Give the freeze a name, such as Year-end close.';
    const from = this.clock.fromInputValue(form.from);
    const to = this.clock.fromInputValue(form.to);
    if (!from || !to) return 'Pick when the freeze starts and when it ends.';
    if (to.getTime() <= from.getTime()) return 'The freeze must end after it starts.';
    if (!form.id && to.getTime() <= Date.now()) return 'The freeze must end in the future.';
    if (to.getTime() - from.getTime() > 366 * 24 * HOUR) return 'A freeze can last a year at most.';
    if (!form.allOrganizations && form.organizations.length === 0) {
      return 'Pick at least one organization.';
    }
    return '';
  });

  protected openNew(): void {
    this.reset();
    // The next full hour, for a day: a start the administrator will almost always change, in the right shape.
    const start = Math.ceil(Date.now() / HOUR) * HOUR;
    this.form.set({
      id: null,
      name: '',
      note: '',
      from: this.clock.inputValue(new Date(start)),
      to: this.clock.inputValue(new Date(start + 24 * HOUR)),
      allOrganizations: true,
      organizations: [],
    });
  }

  protected openEdit(window: FreezeWindow): void {
    this.reset();
    this.form.set({
      id: window.id,
      name: window.name,
      note: window.note,
      from: this.clock.inputValue(window.starts_at),
      to: this.clock.inputValue(window.ends_at),
      allOrganizations: window.organization_ids.length === 0,
      organizations: [...window.organization_ids],
    });
  }

  protected closeForm(): void {
    this.form.set(null);
  }

  protected patch(change: Partial<Form>): void {
    this.form.update((form) => (form ? { ...form, ...change } : form));
    this.error.set('');
  }

  protected text(field: 'name' | 'note' | 'from' | 'to', event: Event): void {
    this.patch({ [field]: (event.target as HTMLInputElement).value } as Partial<Form>);
  }

  protected toggleOrganization(id: string): void {
    const form = this.form();
    if (!form) return;
    const organizations = form.organizations.includes(id)
      ? form.organizations.filter((item) => item !== id)
      : [...form.organizations, id];
    this.patch({ organizations });
  }

  protected async save(): Promise<void> {
    const form = this.form();
    if (!form || this.saving() || this.formProblem()) return;
    const from = this.clock.fromInputValue(form.from);
    const to = this.clock.fromInputValue(form.to);
    if (!from || !to) return;
    const draft = {
      name: form.name.trim(),
      note: form.note.trim(),
      starts_at: from.toISOString(),
      ends_at: to.toISOString(),
      organization_ids: form.allOrganizations ? [] : form.organizations,
    };
    this.saving.set(true);
    this.reset();
    try {
      if (form.id) {
        await this.freezes.update(form.id, draft);
        this.notice.set(`${draft.name} saved.`);
      } else {
        const created = await this.freezes.create(draft);
        this.notice.set(
          created.phase === 'active'
            ? `${draft.name} is in effect. Changes made from now on are announced.`
            : `${draft.name} is scheduled. Changes made during it are announced.`,
        );
      }
      this.form.set(null);
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.saving.set(false);
    }
  }

  protected requestEnd(window: FreezeWindow): void {
    this.confirmRequested.emit({
      title: `End ${window.name} now?`,
      body: 'Changes made from now on are no longer announced as made during a freeze.',
      detail: 'The freeze stays in the list with the changes made during it.',
      confirmLabel: 'End the freeze',
      danger: false,
      run: async () => {
        try {
          await this.freezes.update(window.id, { ends_at: new Date().toISOString() });
          this.notice.set(`${window.name} has ended.`);
        } catch (cause) {
          this.error.set(detailOf(cause));
        }
      },
    });
  }

  protected requestDelete(window: FreezeWindow): void {
    this.confirmRequested.emit({
      title: `Delete ${window.name}?`,
      body:
        window.phase === 'ended'
          ? 'The freeze leaves the list. The changes made during it stay in Changes, no longer marked.'
          : 'The freeze is cancelled: changes are no longer announced as made during it.',
      confirmLabel: 'Delete the freeze',
      danger: true,
      run: async () => {
        try {
          await this.freezes.remove(window.id);
          if (this.form()?.id === window.id) this.form.set(null);
          this.notice.set(`${window.name} deleted.`);
        } catch (cause) {
          this.error.set(detailOf(cause));
        }
      },
    });
  }

  /** "Thu 24 Dec 2026, 18:00": the full date and time, without its seconds. */
  private moment(value: string): string {
    return this.clock.dateTime(value).replace(/:\d{2}( [AP]M)?$/i, '$1');
  }

  private reset(): void {
    this.notice.set('');
    this.error.set('');
  }
}

/** The status pill of one freeze and the line under it. */
export function describe(window: FreezeWindow): { pill: string; state: string; seen: string } {
  const changes = `${window.changes} change${window.changes === 1 ? '' : 's'}`;
  switch (window.phase) {
    case 'scheduled':
      return { pill: 'run', state: 'Scheduled', seen: '' };
    case 'active':
      return {
        pill: 'warn',
        state: 'In effect',
        seen: window.changes === 0 ? 'No change so far' : `${changes} so far`,
      };
    default:
      return {
        pill: 'off',
        state: 'Ended',
        seen: window.changes === 0 ? 'No change was made' : `${changes} made during it`,
      };
  }
}

function detailOf(cause: unknown): string {
  if (cause instanceof HttpErrorResponse) {
    const detail: unknown = (cause.error as { detail?: unknown } | null)?.detail;
    if (typeof detail === 'string') {
      return detail;
    }
  }
  return 'The request could not be completed.';
}
