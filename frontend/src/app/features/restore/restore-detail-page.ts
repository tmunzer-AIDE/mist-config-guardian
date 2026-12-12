import { HttpErrorResponse } from '@angular/common/http';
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
import { RouterLink } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { LiveService } from '../../core/live.service';
import { ClockService } from '../../core/clock.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { extractDetail } from '../../core/ui-state.service';
import { typeLabel } from '../../shared/change-impact';
import { inSentence } from './restore-dialog';
import { RestoreDialogService } from './restore-dialog.service';
import {
  approvalRuleLabel,
  BundleOperation,
  isRestoreInFlight,
  offersCompensation,
  orderedActions,
  restorePill,
  restoreSubject,
  RestoreVerification,
} from './restore.model';
import { RestoreService } from './restore.service';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { PageActions } from '../../shared/page-head';
import { Pill } from '../../shared/status';
import { State } from '../../shared/status';

const FALLBACK_MS = 3000;

const ACTION_WORDS: Record<string, string> = {
  create: 'Create',
  update: 'Update',
  delete: 'Delete',
};
const STATUS_WORDS: Record<string, { label: string; tone: string }> = {
  completed: { label: 'Applied', tone: 'good' },
  executing: { label: 'Running', tone: 'run' },
  failed: { label: 'Failed', tone: 'bad' },
  skipped: { label: 'Skipped', tone: 'off' },
  pending: { label: 'Waiting', tone: 'off' },
};

/** One restore: what it writes, how it went, its approval, and what can be done next. */
@Component({
  selector: 'app-restore-detail-page',
  imports: [RouterLink, SkeletonLines, PageHead, PageActions, Pill, State],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './restore-detail-page.html',
})
export class RestoreDetailPage {
  private readonly api = inject(RestoreService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly auth = inject(AuthService);
  private readonly dialog = inject(RestoreDialogService);
  protected readonly clock = inject(ClockService);

  readonly id = input.required<string>();

  protected readonly operation = signal<BundleOperation | null>(null);
  protected readonly verification = signal<RestoreVerification | null>(null);
  protected readonly missing = signal(false);
  protected readonly failed = signal(false);
  protected readonly reason = signal('');
  protected readonly deciding = signal(false);
  protected readonly decisionError = signal('');
  protected readonly reload = signal(0);
  private request = 0;
  private readonly live = inject(LiveService);
  private unwatch?: () => void;

  protected readonly isAdministrator = computed(() => this.auth.can('administrator'));
  protected readonly isOperator = computed(() => this.auth.can('operator'));

  protected readonly title = computed(() => {
    const operation = this.operation();
    return operation ? `Restore of ${inSentence(restoreSubject(operation, typeLabel))}` : 'Restore';
  });

  protected readonly pill = computed(() => {
    const operation = this.operation();
    return operation ? restorePill(operation) : null;
  });

  protected readonly byline = computed(() => {
    const operation = this.operation();
    if (!operation) return '';
    const parts = [`Planned ${this.clock.when(operation.created_at)}`];
    if (operation.started_at) parts.push(`started ${this.clock.when(operation.started_at)}`);
    if (operation.credential_actor) parts.push(`run with ${operation.credential_actor}`);
    return parts.join(', ') + '.';
  });

  protected readonly rows = computed(() => {
    const operation = this.operation();
    if (!operation) return [];
    const planned = operation.status === 'planned' || operation.status === 'superseded';
    return orderedActions(operation).map((action) => {
      const status =
        action.status === 'failed' && action.outcome_unknown
          ? { label: 'Not confirmed', tone: 'warn' }
          : (STATUS_WORDS[action.status] ?? STATUS_WORDS['pending']);
      return {
        key: `${action.order}`,
        title: `${typeLabel(action.object_type)} “${action.object_name}”`,
        action: ACTION_WORDS[action.action] ?? action.action,
        status: planned ? null : status,
        error: action.error,
        reference: action.reason === 'reference_rewrite',
      };
    });
  });

  protected readonly facts = computed(() => {
    const operation = this.operation();
    if (!operation) return [];
    const facts: { label: string; value: string }[] = [];
    const instant = operation.bundle?.instant;
    facts.push({
      label: 'Restores to',
      value: instant ? `As it was ${this.clock.when(instant)}` : 'What a restore replaced',
    });
    facts.push({ label: 'Mode', value: 'Non-destructive: nothing else is deleted' });
    facts.push({ label: 'Planned', value: this.clock.dateTime(operation.created_at) });
    if (operation.started_at)
      facts.push({ label: 'Started', value: this.clock.dateTime(operation.started_at) });
    if (operation.completed_at)
      facts.push({ label: 'Finished', value: this.clock.dateTime(operation.completed_at) });
    if (operation.credential_actor)
      facts.push({ label: 'Run with', value: operation.credential_actor });
    return facts;
  });

  protected readonly approval = computed(() => this.operation()?.approval ?? null);
  protected readonly approvalRules = computed(() =>
    (this.approval()?.triggered_rules ?? []).map(
      (rule) => `${approvalRuleLabel(rule.rule)}: ${rule.detail}`,
    ),
  );
  /** The signed-in administrator can decide: the approval waits, and they did not ask for it. */
  protected readonly canDecide = computed(() => {
    const approval = this.approval();
    const email = this.auth.user()?.email?.toLowerCase();
    return (
      this.isAdministrator() &&
      approval?.status === 'pending' &&
      this.operation()?.status === 'planned' &&
      !!email &&
      approval.requested_by_email.toLowerCase() !== email
    );
  });

  protected readonly canContinue = computed(() => {
    const operation = this.operation();
    return !!operation && operation.status === 'planned' && this.isOperator();
  });

  protected readonly continueLabel = computed(() =>
    this.isAdministrator() ? 'Continue the restore' : 'Open the plan',
  );

  protected readonly inFlight = computed(() => {
    const operation = this.operation();
    return !!operation && isRestoreInFlight(operation.status);
  });

  protected readonly canUndo = computed(() => {
    const operation = this.operation();
    return !!operation && offersCompensation(operation) && this.isAdministrator();
  });

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      const id = this.id();
      this.reload();
      this.dialog.changed();
      untracked(() => {
        if (org && id) void this.load(org, id);
        else this.stop();
      });
    });
    inject(DestroyRef).onDestroy(() => this.stop());
  }

  private stop(): void {
    ++this.request;
    this.unwatch?.();
    this.unwatch = undefined;
  }

  private async load(org: string, id: string): Promise<void> {
    this.stop();
    const request = this.request;
    this.missing.set(false);
    this.failed.set(false);
    if (this.operation()?.id !== id) {
      this.operation.set(null);
      this.verification.set(null);
    }
    const show = (operation: BundleOperation) => {
      if (request !== this.request || operation.id !== id) return;
      this.operation.set(operation);
      if (isRestoreInFlight(operation.status)) return;
      this.unwatch?.();
      this.unwatch = undefined;
      if (operation.status === 'completed' && !this.verification()) {
        void this.api.verification(org, id).then((verification) => {
          if (request === this.request) this.verification.set(verification);
        }).catch(() => {});
      }
    };
    try {
      const operation = await this.api.get(org, id);
      if (request !== this.request) return;
      show(operation);
      if (isRestoreInFlight(operation.status)) {
        this.unwatch = this.live.watch('restore', { org, id }, show, () => this.api.get(org, id), FALLBACK_MS);
      }
    } catch (cause) {
      if (request !== this.request) return;
      if (cause instanceof HttpErrorResponse && (cause.status === 404 || cause.status === 422))
        this.missing.set(true);
      else this.failed.set(true);
    }
  }

  protected continueRestore(): void {
    const operation = this.operation();
    if (operation) this.dialog.open({ kind: 'resume', operationId: operation.id });
  }

  protected undo(): void {
    const operation = this.operation();
    if (operation) this.dialog.open({ kind: 'compensate', operationId: operation.id });
  }

  protected setReason(event: Event): void {
    this.reason.set((event.target as HTMLTextAreaElement).value);
  }

  protected async decide(approve: boolean): Promise<void> {
    const org = this.organizations.selected()?.id;
    const approval = this.approval();
    const operation = this.operation();
    if (!org || !approval || !operation || this.deciding()) return;
    this.deciding.set(true);
    this.decisionError.set('');
    try {
      const decided = await this.api.decide(org, approval.id, approve, this.reason().trim());
      this.operation.set({ ...operation, approval: decided });
      this.reason.set('');
    } catch (cause) {
      this.decisionError.set(
        cause instanceof HttpErrorResponse
          ? extractDetail(cause)
          : 'The decision could not be recorded.',
      );
    } finally {
      this.deciding.set(false);
    }
  }
}
