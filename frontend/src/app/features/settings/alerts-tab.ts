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
import {
  AlertChannel,
  AlertChannelDraft,
  AlertChannelKind,
  AlertDelivery,
  AlertMinimumSeverity,
  AlertsService,
} from './alerts.service';
import { ConfirmRequest } from './settings-dialogs';
import { Pill } from '../../shared/status';

export const KIND_LABELS: Record<AlertChannelKind, string> = {
  email: 'Email',
  slack: 'Slack',
  teams: 'Microsoft Teams',
  webhook: 'Webhook',
};

export const SEVERITY_LABELS: Record<AlertMinimumSeverity, string> = {
  info: 'Everything',
  warn: 'Warnings and critical',
  crit: 'Critical only',
};

/** What each notification kind covers, in the words the feed uses. */
export const NOTIFICATION_KIND_LABELS: Partial<Record<string, string>> = {
  impact: 'Impact after a change',
  policy: 'Configuration checks',
  freeze: 'Changes during a freeze',
  restore: 'Restores',
  approval: 'Restore approvals',
  webhook: 'Webhook problems',
  snapshot: 'Backups',
  reconciliation: 'Reconciliation',
  credential: 'Service token',
  critical: 'Other critical',
};

const URL_HINTS: Record<AlertChannelKind, string> = {
  email: '',
  slack: 'https://hooks.slack.com/services/…',
  teams: 'https://…powerplatform.com/…/workflows/…',
  webhook: 'https://example.com/guardian-alerts',
};

/** Split a recipients field on commas, semicolons, spaces and new lines. */
export function parseRecipients(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

interface Form {
  id: string | null;
  name: string;
  kind: AlertChannelKind;
  enabled: boolean;
  recipients: string;
  url: string;
  urlSet: boolean;
  urlHost: string;
  secret: string;
  secretSet: boolean;
  clearSecret: boolean;
  minimum: AlertMinimumSeverity;
  allKinds: boolean;
  kinds: string[];
  allOrganizations: boolean;
  organizations: string[];
}

function blankForm(): Form {
  return {
    id: null,
    name: '',
    kind: 'slack',
    enabled: true,
    recipients: '',
    url: '',
    urlSet: false,
    urlHost: '',
    secret: '',
    secretSet: false,
    clearSecret: false,
    minimum: 'warn',
    allKinds: true,
    kinds: [],
    allOrganizations: true,
    organizations: [],
  };
}

/**
 * The alerts panel: where notifications go besides the in-app feed.
 *
 * Server text (a destination's error answer, a delivery's last error) is shown
 * only through interpolation: it is whatever a remote server chose to send.
 */
@Component({
  imports: [Pill],
  selector: 'app-alerts-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './alerts-tab.html',
})
export class AlertsTab {
  private readonly alerts = inject(AlertsService);
  private readonly auth = inject(AuthService);
  private readonly organizationContext = inject(OrganizationContextService);

  readonly confirmRequested = output<ConfirmRequest>();

  protected readonly canManage = computed(() => {
    this.auth.user();
    return this.auth.can('administrator');
  });

  protected readonly list = this.alerts.list;
  protected readonly organizations = this.organizationContext.all;
  protected readonly kindOptions = computed(
    () => this.list()?.kinds ?? Object.keys(NOTIFICATION_KIND_LABELS),
  );
  protected readonly kindLabels = NOTIFICATION_KIND_LABELS;
  protected readonly channelKinds = Object.entries(KIND_LABELS) as [AlertChannelKind, string][];
  protected readonly severities = Object.entries(SEVERITY_LABELS) as [
    AlertMinimumSeverity,
    string,
  ][];

  protected readonly form = signal<Form | null>(null);
  protected readonly saving = signal(false);
  protected readonly busy = signal<string | null>(null);
  protected readonly notice = signal('');
  protected readonly error = signal('');
  protected readonly history = signal<{ id: string; rows: AlertDelivery[] } | null>(null);

  protected readonly rows = computed(() =>
    (this.list()?.items ?? []).map((channel) => ({
      channel,
      kindLabel: KIND_LABELS[channel.kind],
      destination:
        channel.kind === 'email'
          ? channel.recipients.join(', ')
          : channel.url_host || 'URL not set',
      filters: this.describeFilters(channel),
      status: this.status(channel),
    })),
  );

  protected readonly urlHint = computed(() => URL_HINTS[this.form()?.kind ?? 'slack']);

  // ------------------------------------------------------------------ form
  protected openNew(): void {
    this.reset();
    this.form.set(blankForm());
  }

  protected openEdit(channel: AlertChannel): void {
    this.reset();
    this.form.set({
      id: channel.id,
      name: channel.name,
      kind: channel.kind,
      enabled: channel.enabled,
      recipients: channel.recipients.join(', '),
      url: '',
      urlSet: channel.url_set,
      urlHost: channel.url_host,
      secret: '',
      secretSet: channel.signing_secret_set,
      clearSecret: false,
      minimum: channel.minimum_severity,
      allKinds: channel.kinds.length === 0,
      kinds: [...channel.kinds],
      allOrganizations: channel.organization_ids.length === 0,
      organizations: [...channel.organization_ids],
    });
  }

  protected closeForm(): void {
    this.form.set(null);
  }

  protected patch(change: Partial<Form>): void {
    this.form.update((form) => (form ? { ...form, ...change } : form));
    this.error.set('');
  }

  protected text(field: 'name' | 'recipients' | 'url' | 'secret', event: Event): void {
    this.patch({ [field]: (event.target as HTMLInputElement).value } as Partial<Form>);
  }

  protected setKind(event: Event): void {
    this.patch({ kind: (event.target as HTMLSelectElement).value as AlertChannelKind });
  }

  protected setMinimum(event: Event): void {
    this.patch({ minimum: (event.target as HTMLSelectElement).value as AlertMinimumSeverity });
  }

  protected toggleKind(kind: string): void {
    const form = this.form();
    if (!form) return;
    const kinds = form.kinds.includes(kind)
      ? form.kinds.filter((item) => item !== kind)
      : [...form.kinds, kind];
    this.patch({ kinds });
  }

  protected toggleOrganization(id: string): void {
    const form = this.form();
    if (!form) return;
    const organizations = form.organizations.includes(id)
      ? form.organizations.filter((item) => item !== id)
      : [...form.organizations, id];
    this.patch({ organizations });
  }

  protected readonly formProblem = computed(() => {
    const form = this.form();
    if (!form) return '';
    if (!form.name.trim()) return 'Give the channel a name.';
    if (form.kind === 'email' && parseRecipients(form.recipients).length === 0) {
      return 'Add at least one recipient.';
    }
    if (form.kind !== 'email' && !form.url.trim() && !form.urlSet) {
      return 'Paste the webhook URL.';
    }
    if (!form.allKinds && form.kinds.length === 0) return 'Pick at least one kind of alert.';
    if (!form.allOrganizations && form.organizations.length === 0) {
      return 'Pick at least one organization.';
    }
    return '';
  });

  protected async save(): Promise<void> {
    const form = this.form();
    if (!form || this.saving() || this.formProblem()) return;
    const draft: AlertChannelDraft = {
      name: form.name.trim(),
      kind: form.kind,
      enabled: form.enabled,
      recipients: form.kind === 'email' ? parseRecipients(form.recipients) : [],
      minimum_severity: form.minimum,
      kinds: form.allKinds ? [] : form.kinds,
      organization_ids: form.allOrganizations ? [] : form.organizations,
      ...(form.url.trim() ? { url: form.url.trim() } : {}),
      ...(form.kind === 'webhook' && form.secret ? { signing_secret: form.secret } : {}),
      ...(form.kind === 'webhook' && form.clearSecret && !form.secret
        ? { clear_signing_secret: true }
        : {}),
    };
    this.saving.set(true);
    this.error.set('');
    try {
      if (form.id) {
        await this.alerts.update(form.id, draft);
        this.notice.set(`${draft.name} saved.`);
      } else {
        await this.alerts.create(draft);
        this.notice.set(`${draft.name} added. Send a test to check it reaches you.`);
      }
      this.form.set(null);
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.saving.set(false);
    }
  }

  // --------------------------------------------------------------- actions
  protected async toggleEnabled(channel: AlertChannel): Promise<void> {
    await this.run(channel.id, async () => {
      await this.alerts.update(channel.id, { enabled: !channel.enabled });
      this.notice.set(`${channel.name} ${channel.enabled ? 'paused' : 'turned on'}.`);
    });
  }

  protected async test(channel: AlertChannel): Promise<void> {
    await this.run(channel.id, async () => {
      const result = await this.alerts.test(channel.id);
      if (result.ok) {
        this.notice.set(`Test alert sent to ${channel.name}.`);
      } else {
        this.error.set(`The test to ${channel.name} failed: ${result.detail}`);
      }
    });
  }

  protected async toggleHistory(channel: AlertChannel): Promise<void> {
    if (this.history()?.id === channel.id) {
      this.history.set(null);
      return;
    }
    await this.run(channel.id, async () => {
      const rows = await this.alerts.deliveries(channel.id);
      this.history.set({ id: channel.id, rows });
    });
  }

  protected requestDelete(channel: AlertChannel): void {
    this.confirmRequested.emit({
      title: `Delete ${channel.name}?`,
      body: 'Alerts stop going to this channel at once. Alerts already queued for it are dropped.',
      confirmLabel: 'Delete channel',
      danger: true,
      run: async () => {
        try {
          await this.alerts.remove(channel.id);
          this.notice.set(`${channel.name} deleted.`);
          if (this.form()?.id === channel.id) this.form.set(null);
        } catch (cause) {
          this.error.set(detailOf(cause));
        }
      },
    });
  }

  protected deliveryWhen(delivery: AlertDelivery): string {
    return formatInstant(new Date(delivery.sent_at ?? delivery.created_at));
  }

  protected deliveryPill(delivery: AlertDelivery): string {
    return delivery.status === 'sent'
      ? 'good'
      : delivery.status === 'failed'
        ? 'bad'
        : 'warn';
  }

  private async run(id: string, action: () => Promise<void>): Promise<void> {
    if (this.busy()) return;
    this.busy.set(id);
    this.reset();
    try {
      await action();
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.busy.set(null);
    }
  }

  private reset(): void {
    this.notice.set('');
    this.error.set('');
  }

  private describeFilters(channel: AlertChannel): string {
    const kinds =
      channel.kinds.length === 0
        ? 'all alerts'
        : channel.kinds.map((kind) => NOTIFICATION_KIND_LABELS[kind] ?? kind).join(', ');
    const names = this.organizations();
    const organizations =
      channel.organization_ids.length === 0
        ? 'every organization'
        : channel.organization_ids
            .map((id) => names.find((item) => item.id === id)?.name ?? 'a removed organization')
            .join(', ');
    return `${SEVERITY_LABELS[channel.minimum_severity]} · ${kinds} · ${organizations}`;
  }

  private status(channel: AlertChannel): { label: string; pill: string; detail: string } {
    if (!channel.enabled) {
      return { label: 'Paused', pill: 'off', detail: '' };
    }
    if (channel.last_delivery_at === null) {
      return { label: 'Nothing sent yet', pill: 'run', detail: '' };
    }
    const when = formatInstant(new Date(channel.last_delivery_at));
    return channel.last_delivery_ok
      ? { label: 'Delivering', pill: 'good', detail: `Last sent ${when}` }
      : {
          label: 'Failing',
          pill: 'bad',
          detail: `Last try ${when}${channel.last_delivery_detail ? ` · ${channel.last_delivery_detail}` : ''}`,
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
