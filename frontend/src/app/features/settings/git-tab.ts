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
import { formatInstant } from '../../core/format';
import { GitMirror, GitMirrorsService } from './git-mirrors.service';
import { ConfirmRequest } from './settings-dialogs';
import { Pill } from '../../shared/status';

interface Form {
  organizationId: string;
  organizationName: string;
  /** Whether the organization already has a mirror: the token may then be left blank. */
  existing: boolean;
  url: string;
  branch: string;
  username: string;
  token: string;
  enabled: boolean;
}

/**
 * The Git mirror panel: each organization's configuration, kept as files in a
 * Git repository with one commit per change.
 *
 * The access token is write-only. It goes from the field to the save call and
 * is dropped with the form; nothing the API returns contains it.
 */
@Component({
  imports: [Pill],
  selector: 'app-git-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './git-tab.html',
})
export class GitTab {
  private readonly mirrors = inject(GitMirrorsService);
  private readonly auth = inject(AuthService);

  readonly confirmRequested = output<ConfirmRequest>();

  protected readonly canManage = computed(() => {
    this.auth.user();
    return this.auth.can('administrator');
  });

  protected readonly form = signal<Form | null>(null);
  protected readonly saving = signal(false);
  /** The organization a push is running for. */
  protected readonly pushing = signal('');
  protected readonly notice = signal('');
  protected readonly error = signal('');

  protected readonly rows = computed(() =>
    (this.mirrors.list() ?? []).map((mirror) => ({ mirror, ...describe(mirror) })),
  );

  protected readonly formProblem = computed(() => {
    const form = this.form();
    if (!form) return '';
    const url = form.url.trim();
    if (!url) return 'Enter the repository URL.';
    if (!/^https?:\/\/[^/\s]+\/\S+$/i.test(url)) {
      return 'The repository URL starts with https:// and names a repository, as in https://github.com/acme/mist-config.git.';
    }
    if (!form.existing && !form.token.trim()) return 'Enter an access token that can push.';
    return '';
  });

  protected open(mirror: GitMirror): void {
    this.reset();
    this.form.set({
      organizationId: mirror.organization_id,
      organizationName: mirror.organization_name,
      existing: mirror.configured,
      url: mirror.url ?? '',
      branch: mirror.branch ?? 'main',
      username: mirror.username ?? 'git',
      token: '',
      enabled: mirror.enabled ?? true,
    });
  }

  protected closeForm(): void {
    this.form.set(null);
  }

  protected patch(change: Partial<Form>): void {
    this.form.update((form) => (form ? { ...form, ...change } : form));
    this.error.set('');
  }

  protected setText(field: 'url' | 'branch' | 'username' | 'token', event: Event): void {
    this.patch({ [field]: (event.target as HTMLInputElement).value });
  }

  protected async save(): Promise<void> {
    const form = this.form();
    if (!form || this.saving() || this.formProblem()) return;
    this.saving.set(true);
    this.reset();
    try {
      const token = form.token.trim();
      await this.mirrors.save(form.organizationId, {
        url: form.url.trim(),
        branch: form.branch.trim() || 'main',
        username: form.username.trim() || 'git',
        enabled: form.enabled,
        ...(token ? { token } : {}),
      });
      this.form.set(null);
      this.notice.set(
        form.enabled
          ? `Saved. ${form.organizationName} is pushed within five minutes, or now with Push now.`
          : `Saved. The mirror of ${form.organizationName} is paused.`,
      );
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.saving.set(false);
    }
  }

  protected async push(mirror: GitMirror): Promise<void> {
    if (this.pushing()) return;
    this.pushing.set(mirror.organization_id);
    this.reset();
    try {
      const result = await this.mirrors.push(mirror.organization_id);
      if (result.ok) {
        this.notice.set(`${mirror.organization_name}: ${result.detail}`);
      } else {
        this.error.set(`${mirror.organization_name} was not pushed: ${result.detail}`);
      }
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.pushing.set('');
    }
  }

  protected requestRemove(mirror: GitMirror): void {
    this.confirmRequested.emit({
      title: `Stop mirroring ${mirror.organization_name}?`,
      body: 'Guardian forgets the repository and its access token and pushes nothing more.',
      detail: 'The repository itself is left as it is.',
      confirmLabel: 'Stop mirroring',
      danger: true,
      run: async () => {
        try {
          await this.mirrors.remove(mirror.organization_id);
          if (this.form()?.organizationId === mirror.organization_id) this.form.set(null);
          this.notice.set(`${mirror.organization_name} is no longer mirrored.`);
        } catch (cause) {
          this.error.set(detailOf(cause));
        }
      },
    });
  }

  private reset(): void {
    this.notice.set('');
    this.error.set('');
  }
}

/** The status pill and the lines under it for one organization. */
export function describe(mirror: GitMirror): {
  pill: string;
  state: string;
  lines: string[];
  failure: string;
} {
  if (!mirror.configured) {
    return { pill: 'off', state: 'Not set up', lines: [], failure: '' };
  }
  const lines: string[] = [];
  if (mirror.last_success_at) {
    const files = mirror.files ?? 0;
    lines.push(
      `Up to date ${formatInstant(new Date(mirror.last_success_at))} · ${files} file${files === 1 ? '' : 's'}`,
    );
  }
  if (mirror.last_commit) {
    lines.push(`Last commit ${mirror.last_commit.slice(0, 7)}`);
  }
  const failure = mirror.last_error ?? '';
  if (!mirror.enabled) {
    return { pill: 'off', state: 'Paused', lines, failure };
  }
  if (failure) {
    return { pill: 'bad', state: 'Failing', lines, failure };
  }
  if (!mirror.last_success_at) {
    return { pill: 'run', state: 'Waiting for its first push', lines, failure };
  }
  return { pill: 'good', state: 'Mirroring', lines, failure };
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
