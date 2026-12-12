import { HttpErrorResponse } from '@angular/common/http';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  effect,
  ElementRef,
  inject,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { extractDetail } from '../../core/ui-state.service';
import { typeLabel } from '../../shared/change-impact';
import { UiIcon } from '../../shared/ui-icon';
import { RestoreChoice, RestoreDialogService, RestoreRequest } from './restore-dialog.service';
import {
  actionCounts,
  BundleItem,
  BundleOperation,
  BundlePreview,
  BundleRequest,
  BundleWhy,
  hasValidPreparedCredential,
  isRestoreInFlight,
  offersCompensation,
  orderedActions,
  planSignature,
  RestoreAction,
  RestoreCredential,
  RestoreVerification,
  storedTokenCanWrite,
} from './restore.model';
import { RestoreService } from './restore.service';
import { Seg } from '../../shared/seg';
import { Pill } from '../../shared/status';
import { State } from '../../shared/status';

type Step = 'review' | 'confirm' | 'result';
type Method = 'saved' | 'mist' | 'token';

/** How often a running restore is read again. */
const POLL_MS = 2000;

const GROUP_ORDER = ['required', 'recommended', 'optional', 'not_restorable'] as const;

/** An object of the review list, with the words and the tick it shows. */
interface ReviewRow {
  item: BundleItem;
  title: string;
  sub: string;
  child: boolean;
  checked: boolean;
  locked: boolean;
  tag: string;
  skipped: boolean;
}

/** One line of the result table. */
interface ResultRow {
  key: string;
  title: string;
  sub: string;
  result: string;
  tone: string;
}

/**
 * "Network template" reads "network template" inside a sentence; an acronym
 * ("WLAN template", "WxLAN rule") keeps its capitals.
 */
export function inSentence(label: string): string {
  const first = label.split(' ')[0];
  return /[A-Z]/.test(first.slice(1)) ? label : label.charAt(0).toLowerCase() + label.slice(1);
}

function secretKey(objectId: string, path: string): string {
  return `${objectId}\n${path}`;
}

function sideKey(objectId: string, slot: string): string {
  return `${objectId}\n${slot}`;
}

function problem(cause: unknown): string {
  if (cause instanceof HttpErrorResponse) {
    if (cause.status === 0) return 'The application server could not be reached. Try again.';
    return extractDetail(cause);
  }
  return cause instanceof Error ? cause.message : 'The request could not be completed.';
}

function bytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${Math.round(size / 1024)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * The restore dialog: review what restoring one object takes with it, confirm
 * with a credential, then follow the run to its result.
 *
 * It is opened through `RestoreDialogService` from a change, a version, or the
 * restore log, and plans with the dependency-aware restore routes. The
 * credential typed here is held only while the dialog is open.
 */
@Component({
  selector: 'app-restore-dialog',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [UiIcon, Seg, Pill, State],
  templateUrl: './restore-dialog.html',
})
export class RestoreDialog {
  private readonly service = inject(RestoreDialogService);
  private readonly api = inject(RestoreService);
  private readonly organizations = inject(OrganizationContextService);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  protected readonly clock = inject(ClockService);

  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');

  protected readonly request = signal<RestoreRequest | null>(null);
  protected readonly step = signal<Step>('review');
  protected readonly choiceIndex = signal(0);

  // Review
  private readonly include = signal<ReadonlySet<string>>(new Set());
  private readonly exclude = signal<ReadonlySet<string>>(new Set());
  private readonly excludeSide = signal<ReadonlySet<string>>(new Set());
  private readonly secrets = signal<ReadonlyMap<string, string>>(new Map());
  protected readonly preview = signal<BundlePreview | null>(null);
  protected readonly previewing = signal(false);

  // Confirm and result
  protected readonly operation = signal<BundleOperation | null>(null);
  /** In a compensation, the restore whose writes it reverses. */
  protected readonly compensating = signal<string | null>(null);
  private reviewedSignature = '';
  protected readonly planChanged = signal(false);
  protected readonly method = signal<Method>('mist');
  protected readonly mistEmail = signal('');
  protected readonly mistPassword = signal('');
  protected readonly apiToken = signal('');
  protected readonly verification = signal<RestoreVerification | null>(null);
  protected readonly allActions = signal(false);

  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly loading = signal(false);

  /** Something was stored or run while the dialog was open. */
  private touched = false;
  private generation = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;

  protected readonly organization = this.organizations.selected;
  protected readonly isAdministrator = computed(() => this.auth.can('administrator'));
  protected readonly savedToken = computed(() => storedTokenCanWrite(this.organization()));
  protected readonly methodOptions = computed<[Method, string][]>(() => [
    ...(this.savedToken() ? [['saved', 'Organization token'] as [Method, string]] : []),
    ['mist', 'Mist account'],
    ['token', 'API token'],
  ]);

  protected readonly choices = computed(() => {
    const request = this.request();
    return request?.kind === 'restore' ? request.choices : [];
  });
  protected readonly choice = computed<RestoreChoice | null>(
    () => this.choices()[this.choiceIndex()] ?? null,
  );

  // ------------------------------------------------------------------ titles

  /** The object the restore is about: the choice, or the target its plan records. */
  private readonly subject = computed<{ object_type: string; name: string } | null>(() => {
    const choice = this.choice();
    if (choice) return choice;
    const operation = this.operation();
    const target = operation?.bundle?.items.find((item) => item.why.kind === 'target');
    if (target) return target;
    const first = operation ? orderedActions(operation)[0] : undefined;
    return first ? { object_type: first.object_type, name: first.object_name } : null;
  });

  protected readonly title = computed(() => {
    const subject = this.subject();
    const what = subject
      ? `${inSentence(typeLabel(subject.object_type))} “${subject.name}”`
      : 'configuration';
    return this.compensating() ? `Undo the restore of ${what}` : `Restore ${what}`;
  });

  protected readonly subtitle = computed(() => {
    const step = this.step();
    const operation = this.operation();
    if (step === 'review') return this.choice()?.context ?? '';
    if (!operation) return '';
    if (step === 'confirm') {
      const count = operation.actions.length;
      if (this.compensating()) {
        return `${count} ${count === 1 ? 'action reverses' : 'actions reverse'} what the restore applied.`;
      }
      const instant = operation.bundle?.instant ?? operation.target_at;
      return `${count} ${count === 1 ? 'object' : 'objects'}, as ${count === 1 ? 'it was' : 'they were'} ${this.clock.when(instant)}.`;
    }
    const started = operation.started_at ?? operation.created_at;
    const by = operation.credential_actor ? ` with ${operation.credential_actor}` : '';
    if (operation.completed_at) {
      const seconds = Math.max(
        1,
        Math.round((Date.parse(operation.completed_at) - Date.parse(started)) / 1000),
      );
      return `Started ${this.clock.when(started)}${by} · finished in ${seconds < 120 ? `${seconds} seconds` : `${Math.round(seconds / 60)} minutes`}.`;
    }
    return `Started ${this.clock.when(started)}${by}.`;
  });

  // ------------------------------------------------------------------ review

  private readonly items = computed(() => {
    const preview = this.preview();
    return preview ? GROUP_ORDER.flatMap((group) => preview.groups[group] ?? []) : [];
  });

  private nameOf(id: string): string {
    const item = this.items().find((candidate) => candidate.logical_object_id === id);
    return item ? `${typeLabel(item.object_type)} “${item.name}”` : 'another object';
  }

  private why(why: BundleWhy): string {
    switch (why.kind) {
      case 'target': {
        const instant = this.preview()?.instant;
        return instant ? `As it was ${this.clock.when(instant)}` : '';
      }
      case 'child_of':
        return `Deleted with ${this.nameOf(why.parent)}`;
      case 'required_by':
        return `${this.nameOf(why.by)} needs it (${why.path}) and it is deleted, so it is restored too`;
      case 'changed_since':
        return `${this.nameOf(why.by)} uses it (${why.path}) and it changed since. Tick to put it back as it was too`;
      case 'assigned_at_deletion':
        return `It named ${this.nameOf(why.to)} when that was deleted. Adds it back (${why.path})`;
    }
  }

  private static readonly ACTION_WORDS: Record<string, string> = {
    create: 'Create',
    update: 'Update',
    delete: 'Delete',
  };

  /** The target, when it already holds what it held then: nothing to restore. */
  protected readonly targetMatches = computed(() => {
    const target = this.items().find((item) => item.why.kind === 'target');
    return !!target && target.action === null;
  });

  protected readonly rows = computed<ReviewRow[]>(() =>
    this.items()
      .filter((item) => item.action !== null || item.group === 'not_restorable')
      .map((item) => {
        const notRestorable = item.group === 'not_restorable';
        const why = this.why(item.why);
        const sub = [why, ...item.notes].filter(Boolean).join('. ');
        const action = item.action ? RestoreDialog.ACTION_WORDS[item.action] : '';
        return {
          item,
          title: `${typeLabel(item.object_type)} “${item.name}”`,
          sub,
          child: item.why.kind !== 'target' && item.why.kind !== 'required_by',
          checked: item.selected,
          locked: item.group === 'required' || notRestorable,
          tag:
            item.group === 'required' && item.why.kind !== 'target'
              ? `${action} · required`
              : action,
          skipped: notRestorable,
        };
      }),
  );

  /** Objects that already hold what they held then: shown, not written. */
  protected readonly inPlace = computed(() =>
    this.items()
      .filter(
        (item) =>
          item.action === null && item.group !== 'not_restorable' && item.why.kind !== 'target',
      )
      .map((item) => `${typeLabel(item.object_type)} “${item.name}”`),
  );

  protected readonly selectionNote = computed(() => {
    const rows = this.rows();
    const selected = rows.filter((row) => row.checked).length;
    const left = rows.length - selected;
    return `${selected} ${selected === 1 ? 'object' : 'objects'} selected${left ? ` · ${left} left out` : ''}`;
  });

  protected readonly secretFields = computed(() => {
    const preview = this.preview();
    if (!preview) return [];
    const typed = this.secrets();
    const fields = new Map<string, { id: string; name: string; path: string; typed: boolean }>();
    for (const needed of preview.secrets_needed) {
      fields.set(secretKey(needed.logical_object_id, needed.path), {
        id: needed.logical_object_id,
        name: needed.name,
        path: needed.path,
        typed: false,
      });
    }
    for (const entry of preview.secrets_typed) {
      const key = secretKey(entry.logical_object_id, entry.path);
      if (!fields.has(key) && typed.has(key)) {
        fields.set(key, {
          id: entry.logical_object_id,
          name:
            this.items().find((item) => item.logical_object_id === entry.logical_object_id)?.name ??
            '',
          path: entry.path,
          typed: true,
        });
      }
    }
    return [...fields.entries()].map(([key, field]) => ({ key, ...field }));
  });

  protected readonly sideContent = computed(() =>
    (this.preview()?.side_content ?? []).map((piece) => ({
      key: sideKey(piece.logical_object_id, piece.slot),
      piece,
      label: `${piece.slot.replace(/_/g, ' ')} of ${piece.name ?? 'an object in this restore'}`,
      size: bytes(piece.size),
    })),
  );

  protected readonly counts = computed(() => {
    const step = this.step();
    const actions =
      step === 'review' ? (this.preview()?.actions ?? []) : (this.operation()?.actions ?? []);
    const counts = actionCounts(actions);
    return `${counts.create} ${counts.create === 1 ? 'create' : 'creates'} · ${counts.update} ${counts.update === 1 ? 'update' : 'updates'} · ${counts.delete} ${counts.delete === 1 ? 'delete' : 'deletes'}`;
  });

  protected readonly canContinue = computed(() => {
    const preview = this.preview();
    return (
      !!preview &&
      !this.previewing() &&
      !this.busy() &&
      preview.actions.length > 0 &&
      preview.preflight_errors.length === 0
    );
  });

  // ------------------------------------------------------------------ confirm

  protected readonly approval = computed(() => this.operation()?.approval ?? null);
  protected readonly approvalRequired = computed(
    () => this.operation()?.approval_required === true,
  );
  /** Execution waits for a second administrator. */
  protected readonly awaitingApproval = computed(
    () => this.approvalRequired() && this.approval()?.status !== 'approved',
  );

  protected readonly credentialReady = computed(() => {
    switch (this.method()) {
      case 'saved':
        return this.savedToken();
      case 'mist':
        return !!this.mistEmail().trim() && !!this.mistPassword();
      case 'token':
        return !!this.apiToken().trim();
    }
  });

  /** The plan was already backed up and its credential is still held: Restore only queues it. */
  protected readonly prepared = computed(() => {
    const operation = this.operation();
    return !!operation && operation.status === 'planned' && hasValidPreparedCredential(operation);
  });

  protected readonly canRestore = computed(() => {
    const operation = this.operation();
    return (
      !!operation &&
      operation.status === 'planned' &&
      this.isAdministrator() &&
      !this.awaitingApproval() &&
      operation.preflight_errors.length === 0 &&
      operation.actions.length > 0 &&
      (this.prepared() || this.credentialReady()) &&
      !this.busy()
    );
  });

  protected readonly restoreLabel = computed(() => {
    const count = this.operation()?.actions.length ?? 0;
    if (this.busy()) return this.prepared() ? 'Starting…' : 'Backing up…';
    if (this.compensating()) return `Undo ${count} ${count === 1 ? 'action' : 'actions'}`;
    if (this.planChanged()) return 'Restore with the updated plan';
    return `Restore ${count} ${count === 1 ? 'object' : 'objects'}`;
  });

  // ------------------------------------------------------------------ result

  protected readonly inFlight = computed(() => {
    const operation = this.operation();
    return !!operation && isRestoreInFlight(operation.status);
  });

  protected readonly outcome = computed<{ label: string; tone: string; text: string } | null>(
    () => {
      const operation = this.operation();
      if (!operation) return null;
      const verification = this.verification();
      switch (operation.status) {
        case 'queued':
          return { label: 'Queued', tone: 'run', text: 'The restore is waiting for a worker.' };
        case 'running':
          return {
            label: 'Running',
            tone: 'run',
            text: 'Objects are being written to Mist, in dependency order.',
          };
        case 'completed':
          return verification && !verification.verified
            ? {
                label: 'Restored, checks failed',
                tone: 'warn',
                text: 'Every action was applied, but a check after the restore did not pass. See below.',
              }
            : {
                label: 'Restored and verified',
                tone: 'good',
                text: 'Every restored object was read back from Mist and matches what was planned.',
              };
        case 'compensation_available':
          return {
            label: 'Stopped part way',
            tone: 'bad',
            text: 'The restore stopped after writing some objects. You can undo what it applied.',
          };
        case 'failed':
          return {
            label: 'Restore failed',
            tone: 'bad',
            text: 'The restore stopped. Nothing after the failed action was written.',
          };
        case 'compensated':
          return {
            label: 'Undone',
            tone: 'warn',
            text: 'What this restore applied was reversed.',
          };
        default:
          return { label: operation.status.replace(/_/g, ' '), tone: 'off', text: '' };
      }
    },
  );

  protected readonly progress = computed(() => {
    const operation = this.operation();
    if (!operation) return { done: 0, total: 0, percent: 0 };
    const actions = orderedActions(operation);
    const done = actions.filter(
      (action) => action.status === 'completed' || action.status === 'skipped',
    ).length;
    const total = actions.length;
    return {
      done,
      total,
      percent: total
        ? Math.round((100 * done) / total)
        : operation.status === 'completed'
          ? 100
          : 0,
    };
  });

  private static readonly RESULT_WORDS: Record<string, Record<string, string>> = {
    completed: { create: 'Created', update: 'Updated', delete: 'Deleted' },
  };

  private resultOf(action: RestoreAction): { result: string; tone: string } {
    switch (action.status) {
      case 'completed':
        return {
          result: RestoreDialog.RESULT_WORDS['completed'][action.action] ?? 'Applied',
          tone: '',
        };
      case 'executing':
        return { result: 'Running', tone: 'run' };
      case 'failed':
        return action.outcome_unknown
          ? { result: 'Not confirmed', tone: 'warn' }
          : { result: 'Failed', tone: 'bad' };
      case 'skipped':
        return { result: 'Skipped', tone: 'off' };
      default:
        return { result: 'Waiting', tone: 'off' };
    }
  }

  protected readonly resultRows = computed<ResultRow[]>(() => {
    const operation = this.operation();
    if (!operation) return [];
    return orderedActions(operation).map((action) => {
      const { result, tone } = this.resultOf(action);
      const notes = [action.error];
      if (
        action.resulting_mist_id &&
        action.resulting_mist_id !== action.current_mist_id &&
        action.action === 'create'
      ) {
        notes.push('It has a new Mist ID, and what named the old one was updated.');
      }
      return {
        key: `${action.order}`,
        title: `${typeLabel(action.object_type)} “${action.object_name}”`,
        sub: notes.filter(Boolean).join(' '),
        result,
        tone,
      };
    });
  });

  /** The plan's actions in order, for a plan shown before it runs. */
  protected readonly planRows = computed(() => {
    const operation = this.operation();
    return operation
      ? orderedActions(operation).map((action) => ({
          key: `${action.order}`,
          title: `${typeLabel(action.object_type)} “${action.object_name}”`,
          action: RestoreDialog.ACTION_WORDS[action.action] ?? action.action,
        }))
      : [];
  });

  protected readonly visibleResultRows = computed(() =>
    this.allActions() ? this.resultRows() : this.resultRows().slice(0, 8),
  );

  protected readonly canUndo = computed(() => {
    const operation = this.operation();
    return (
      !!operation && !this.compensating() && offersCompensation(operation) && this.isAdministrator()
    );
  });

  constructor() {
    effect(() => {
      const request = this.service.request();
      untracked(() => {
        if (request) this.start(request);
      });
    });
    inject(DestroyRef).onDestroy(() => this.stopPolling());
  }

  // ------------------------------------------------------------------ lifecycle

  private reset(): void {
    this.generation += 1;
    this.stopPolling();
    this.step.set('review');
    this.choiceIndex.set(0);
    this.include.set(new Set());
    this.exclude.set(new Set());
    this.excludeSide.set(new Set());
    this.secrets.set(new Map());
    this.preview.set(null);
    this.previewing.set(false);
    this.operation.set(null);
    this.compensating.set(null);
    this.reviewedSignature = '';
    this.planChanged.set(false);
    this.method.set(this.savedToken() ? 'saved' : 'mist');
    this.mistEmail.set('');
    this.mistPassword.set('');
    this.apiToken.set('');
    this.verification.set(null);
    this.allActions.set(false);
    this.busy.set(false);
    this.error.set('');
    this.loading.set(false);
    this.touched = false;
  }

  private start(request: RestoreRequest): void {
    this.reset();
    this.request.set(request);
    const dialog = this.dialog().nativeElement;
    if (!dialog.open) dialog.showModal();
    if (request.kind === 'restore') {
      const first = request.choices.findIndex((choice) => !choice.unavailable);
      this.choiceIndex.set(Math.max(0, first));
      void this.loadPreview();
    } else if (request.kind === 'resume') {
      void this.resume(request.operationId);
    } else {
      void this.planCompensation(request.operationId);
    }
  }

  protected close(): void {
    this.dialog().nativeElement.close();
  }

  /** The native close, from Escape, the close button or Done. */
  protected onClosed(): void {
    this.generation += 1;
    this.stopPolling();
    // Typed secrets and credentials go with the dialog.
    this.secrets.set(new Map());
    this.mistPassword.set('');
    this.apiToken.set('');
    this.request.set(null);
    this.service.closed(this.touched);
  }

  /** Escape while a request is in flight would orphan its answer: wait for it. */
  protected onCancel(event: Event): void {
    if (this.busy()) event.preventDefault();
  }

  private org(): string | null {
    return this.organization()?.id ?? null;
  }

  // ------------------------------------------------------------------ review

  protected chooseObject(event: Event): void {
    this.choiceIndex.set(Number((event.target as HTMLSelectElement).value));
    this.include.set(new Set());
    this.exclude.set(new Set());
    this.excludeSide.set(new Set());
    this.secrets.set(new Map());
    void this.loadPreview();
  }

  private bundleRequest(): BundleRequest | null {
    const choice = this.choice();
    if (!choice) return null;
    const request: BundleRequest = { logical_object_id: choice.logical_object_id };
    if (choice.at) request.at = choice.at;
    if (this.include().size) request.include = [...this.include()];
    if (this.exclude().size) request.exclude = [...this.exclude()];
    const secrets = [...this.secrets().entries()].filter(([, value]) => value !== '');
    if (secrets.length) {
      request.secrets = secrets.map(([key, value]) => {
        const [logical_object_id, path] = key.split('\n');
        return { logical_object_id, path, value };
      });
    }
    if (this.excludeSide().size) {
      request.exclude_side_content = [...this.excludeSide()].map((key) => {
        const [logical_object_id, slot] = key.split('\n');
        return { logical_object_id, slot };
      });
    }
    return request;
  }

  protected async loadPreview(): Promise<void> {
    const org = this.org();
    const choice = this.choice();
    const request = this.bundleRequest();
    if (!org || !choice || !request) return;
    if (choice.unavailable) {
      this.preview.set(null);
      this.error.set('');
      return;
    }
    const generation = ++this.generation;
    this.previewing.set(true);
    this.error.set('');
    try {
      const preview = await this.api.previewBundle(org, request);
      if (generation !== this.generation) return;
      this.preview.set(preview);
    } catch (cause) {
      if (generation !== this.generation) return;
      this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.previewing.set(false);
    }
  }

  protected toggle(row: ReviewRow): void {
    if (row.locked || this.previewing()) return;
    const id = row.item.logical_object_id;
    const flip = (set: ReadonlySet<string>) => {
      const next = new Set(set);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    };
    if (row.item.group === 'recommended') this.exclude.update(flip);
    if (row.item.group === 'optional') this.include.update(flip);
    void this.loadPreview();
  }

  protected toggleSide(key: string): void {
    this.excludeSide.update((set) => {
      const next = new Set(set);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
    void this.loadPreview();
  }

  protected setSecret(key: string, event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    if ((this.secrets().get(key) ?? '') === value) return;
    this.secrets.update((map) => new Map(map).set(key, value));
    void this.loadPreview();
  }

  protected secretValue(key: string): string {
    return this.secrets().get(key) ?? '';
  }

  protected sideSelected(key: string): boolean {
    return !this.excludeSide().has(key);
  }

  protected async continueToConfirm(): Promise<void> {
    const org = this.org();
    const request = this.bundleRequest();
    if (!org || !request || !this.canContinue()) return;
    const generation = this.generation;
    this.busy.set(true);
    this.error.set('');
    try {
      const operation = await this.api.createBundle(org, request);
      if (generation !== this.generation) return;
      this.touched = true;
      this.operation.set(operation);
      this.reviewedSignature = planSignature(operation.actions);
      this.step.set('confirm');
    } catch (cause) {
      if (generation === this.generation) this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.busy.set(false);
    }
  }

  /** Back to the review: the stored plan is left as it is, and a new one is stored on Continue. */
  protected back(): void {
    this.step.set('review');
    this.error.set('');
    this.planChanged.set(false);
    void this.loadPreview();
  }

  // ------------------------------------------------------------------ resume and compensation

  private async resume(operationId: string): Promise<void> {
    const org = this.org();
    if (!org) return;
    const generation = this.generation;
    this.loading.set(true);
    this.step.set('confirm');
    try {
      let operation = await this.api.get(org, operationId);
      // A draft that a backup replaced continues as the plan that replaced it.
      for (
        let hops = 0;
        operation.status === 'superseded' && operation.superseded_by && hops < 5;
        hops += 1
      ) {
        operation = await this.api.get(org, operation.superseded_by);
      }
      if (generation !== this.generation) return;
      this.operation.set(operation);
      this.reviewedSignature = planSignature(operation.actions);
      if (operation.status !== 'planned') this.showResult();
    } catch (cause) {
      if (generation === this.generation) this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.loading.set(false);
    }
  }

  private async planCompensation(operationId: string): Promise<void> {
    const org = this.org();
    if (!org) return;
    const generation = this.generation;
    this.compensating.set(operationId);
    this.step.set('confirm');
    this.loading.set(true);
    try {
      const plan = await this.api.planCompensation(org, operationId);
      if (generation !== this.generation) return;
      this.touched = true;
      this.operation.set(plan);
      this.reviewedSignature = planSignature(plan.actions);
    } catch (cause) {
      if (generation === this.generation) this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.loading.set(false);
    }
  }

  protected undo(): void {
    const operation = this.operation();
    if (!operation) return;
    this.reset();
    this.request.set({ kind: 'compensate', operationId: operation.id });
    this.touched = true;
    void this.planCompensation(operation.id);
  }

  // ------------------------------------------------------------------ confirm

  protected setMethod(method: Method): void {
    this.method.set(method);
    this.error.set('');
  }

  protected setText(target: 'email' | 'password' | 'token', event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    if (target === 'email') this.mistEmail.set(value);
    if (target === 'password') this.mistPassword.set(value);
    if (target === 'token') this.apiToken.set(value);
  }

  private credential(): RestoreCredential | null {
    switch (this.method()) {
      case 'saved':
        return null;
      case 'mist':
        return { mist_login: { email: this.mistEmail().trim(), password: this.mistPassword() } };
      case 'token':
        return this.apiToken().trim();
    }
  }

  protected async askApproval(): Promise<void> {
    const org = this.org();
    const operation = this.operation();
    if (!org || !operation) return;
    const generation = this.generation;
    this.busy.set(true);
    this.error.set('');
    try {
      const approval = await this.api.requestApproval(org, operation.id);
      if (generation !== this.generation) return;
      this.touched = true;
      this.operation.set({ ...operation, approval });
    } catch (cause) {
      if (generation === this.generation) this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.busy.set(false);
    }
  }

  protected async restore(): Promise<void> {
    const org = this.org();
    let operation = this.operation();
    if (!org || !operation || !this.canRestore()) return;
    const generation = this.generation;
    this.busy.set(true);
    this.error.set('');
    try {
      const compensating = this.compensating();
      if (compensating) {
        const queued = await this.api.executeCompensation(org, compensating, this.credential());
        if (generation !== this.generation) return;
        this.touched = true;
        this.operation.set(queued);
        this.showResult();
        return;
      }
      if (!this.prepared()) {
        // A fresh backup of everything the plan writes, which builds the plan again over it.
        const prepared = await this.api.prepare(org, operation.id, this.credential());
        if (generation !== this.generation) return;
        this.touched = true;
        this.mistPassword.set('');
        this.apiToken.set('');
        this.operation.set(prepared);
        operation = prepared;
        if (prepared.preflight_errors.length > 0) return;
        if (planSignature(prepared.actions) !== this.reviewedSignature) {
          // Mist moved since the review: show the new plan before writing anything.
          this.reviewedSignature = planSignature(prepared.actions);
          this.planChanged.set(true);
          return;
        }
        if (prepared.approval_required && prepared.approval?.status !== 'approved') return;
      }
      const queued = await this.api.executePrepared(org, operation.id);
      if (generation !== this.generation) return;
      this.touched = true;
      this.operation.set(queued);
      this.showResult();
    } catch (cause) {
      if (generation === this.generation) this.error.set(problem(cause));
    } finally {
      if (generation === this.generation) this.busy.set(false);
    }
  }

  // ------------------------------------------------------------------ result

  private showResult(): void {
    this.step.set('result');
    const operation = this.operation();
    if (!operation) return;
    if (isRestoreInFlight(operation.status)) this.schedulePoll();
    else void this.loadVerification();
  }

  private schedulePoll(): void {
    this.stopPolling();
    const generation = this.generation;
    this.timer = setTimeout(() => void this.poll(generation), POLL_MS);
  }

  private stopPolling(): void {
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
  }

  private async poll(generation: number): Promise<void> {
    const org = this.org();
    const operation = this.operation();
    if (!org || !operation || generation !== this.generation) return;
    try {
      const next = await this.api.get(org, operation.id);
      if (generation !== this.generation) return;
      this.operation.set(next);
      if (isRestoreInFlight(next.status)) this.schedulePoll();
      else void this.loadVerification();
    } catch {
      // A missed read is retried; the restore runs on the server either way.
      if (generation === this.generation) this.schedulePoll();
    }
  }

  private async loadVerification(): Promise<void> {
    const org = this.org();
    const operation = this.operation();
    if (!org || !operation || operation.status !== 'completed') return;
    const generation = this.generation;
    try {
      const verification = await this.api.verification(org, operation.id);
      if (generation === this.generation) this.verification.set(verification);
    } catch {
      // The outcome still shows; only the checks are missing.
    }
  }

  protected openInLog(): void {
    const operation = this.operation();
    if (!operation) return;
    this.close();
    void this.router.navigate(['/restores', operation.id]);
  }
}
