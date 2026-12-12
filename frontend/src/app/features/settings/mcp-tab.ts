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
import { OrganizationContextService } from '../../core/organization-context.service';
import { McpToken, McpTokensService } from './mcp-tokens.service';
import { ConfirmRequest, SecretReveal } from './settings-dialogs';
import { Pill } from '../../shared/status';

/** How long a new token lives; `0` never expires. */
export const EXPIRY_CHOICES: readonly (readonly [number, string])[] = [
  [30, '30 days'],
  [90, '90 days'],
  [365, '1 year'],
  [0, 'Never'],
];

interface Form {
  name: string;
  days: number;
  allOrganizations: boolean;
  organizations: string[];
}

/**
 * The AI clients panel: access tokens for the read-only MCP endpoint.
 *
 * A token's value passes through here exactly once, from the create call to
 * the page's one-time dialog. It is never kept in a signal of this component.
 */
@Component({
  imports: [Pill],
  selector: 'app-mcp-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './mcp-tab.html',
})
export class McpTab {
  private readonly tokens = inject(McpTokensService);
  private readonly auth = inject(AuthService);
  private readonly organizationContext = inject(OrganizationContextService);

  readonly confirmRequested = output<ConfirmRequest>();
  readonly secretRevealed = output<SecretReveal>();

  protected readonly canManage = computed(() => {
    this.auth.user();
    return this.auth.can('administrator');
  });

  protected readonly list = this.tokens.list;
  protected readonly organizations = this.organizationContext.all;
  protected readonly expiryChoices = EXPIRY_CHOICES;
  /** Where clients connect: the API's answer, or this page's own origin. */
  protected readonly endpoint = computed(
    () => this.list()?.endpoint ?? `${globalThis.location?.origin ?? ''}/mcp`,
  );

  protected readonly form = signal<Form | null>(null);
  protected readonly saving = signal(false);
  protected readonly notice = signal('');
  protected readonly error = signal('');

  protected readonly rows = computed(() => {
    const names = this.organizations();
    const now = Date.now();
    return (this.list()?.items ?? []).map((token) => {
      const expired = token.expires_at !== null && new Date(token.expires_at).getTime() <= now;
      return {
        token,
        reads:
          token.organization_ids.length === 0
            ? 'Every organization'
            : token.organization_ids
                .map((id) => names.find((item) => item.id === id)?.name ?? 'a removed organization')
                .join(', '),
        used: token.last_used_at
          ? `Last used ${formatInstant(new Date(token.last_used_at))}`
          : 'Never used',
        expiry: expired
          ? 'Expired'
          : token.expires_at
            ? `Expires ${formatInstant(new Date(token.expires_at))}`
            : 'Does not expire',
        pill: expired ? 'bad' : token.last_used_at ? 'good' : 'run',
        state: expired ? 'Expired' : token.last_used_at ? 'In use' : 'Not used yet',
      };
    });
  });

  protected readonly formProblem = computed(() => {
    const form = this.form();
    if (!form) return '';
    if (!form.name.trim()) return 'Name the client this token is for.';
    if (!form.allOrganizations && form.organizations.length === 0) {
      return 'Pick at least one organization.';
    }
    return '';
  });

  protected openNew(): void {
    this.reset();
    this.form.set({ name: '', days: 90, allOrganizations: true, organizations: [] });
  }

  protected closeForm(): void {
    this.form.set(null);
  }

  protected patch(change: Partial<Form>): void {
    this.form.update((form) => (form ? { ...form, ...change } : form));
    this.error.set('');
  }

  protected setName(event: Event): void {
    this.patch({ name: (event.target as HTMLInputElement).value });
  }

  protected setDays(event: Event): void {
    this.patch({ days: Number((event.target as HTMLSelectElement).value) });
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
    this.saving.set(true);
    this.reset();
    try {
      const created = await this.tokens.create({
        name: form.name.trim(),
        organization_ids: form.allOrganizations ? [] : form.organizations,
        expires_in_days: form.days > 0 ? form.days : null,
      });
      this.form.set(null);
      this.notice.set(`${created.name} created.`);
      this.secretRevealed.emit({
        title: `Access token for ${created.name}`,
        body: 'Paste this token into the AI client as its bearer token.',
        value: created.token,
        endpoint: this.endpoint(),
        note: 'Only a digest of this token is stored, so no page in this application can display it again. Closing this dialog discards it: revoke the token and create another if you lose it.',
      });
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.saving.set(false);
    }
  }

  protected requestRevoke(token: McpToken): void {
    this.confirmRequested.emit({
      title: `Revoke ${token.name}?`,
      body: 'The client using this token loses access at once. This cannot be undone.',
      confirmLabel: 'Revoke token',
      danger: true,
      run: async () => {
        try {
          await this.tokens.revoke(token.id);
          this.notice.set(`${token.name} revoked.`);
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

function detailOf(cause: unknown): string {
  if (cause instanceof HttpErrorResponse) {
    const detail: unknown = (cause.error as { detail?: unknown } | null)?.detail;
    if (typeof detail === 'string') {
      return detail;
    }
  }
  return 'The request could not be completed.';
}
