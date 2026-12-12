import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';

import { LiveService } from '../core/live.service';
import { formatRelative } from '../core/format';
import { OrganizationContextService } from '../core/organization-context.service';
import { StatusKind } from '../shared/status';

/**
 * The few readings worth seeing from every page: whether the backup keeps up,
 * when the last change arrived, and the build.
 */
@Component({
  selector: 'footer[app-statusbar]',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'statusbar', id: 'statusbar', 'aria-label': 'Status' },
  template: `
    <span class="state"><i [class]="'mk ' + status().kind"></i>{{ status().label }}</span>
    <span class="livemark" data-fixed [attr.data-state]="live.state()">{{ live.label() }}</span>
    <span>{{ lastReceived() }}</span>
    @if (organization(); as org) {
      <span>Org {{ org.name }}</span>
    }
    <a class="end" routerLink="/settings/health">{{ buildLabel() || 'Service health' }}</a>
  `,
})
export class AppStatusbar {
  /** False when a service component is not healthy; null before the first check. */
  readonly serviceHealthy = input<boolean | null>(null);
  readonly buildLabel = input('');

  protected readonly live = inject(LiveService);
  private readonly organizations = inject(OrganizationContextService);
  protected readonly organization = this.organizations.selected;

  protected readonly status = computed<{ kind: StatusKind; label: string }>(() => {
    const organization = this.organizations.selected();
    if (!organization) {
      return { kind: 'off', label: 'No organization yet' };
    }
    if (organization.status !== 'verified' || organization.credential_error) {
      return { kind: 'bad', label: 'Mist token needs attention' };
    }
    if (!organization.initial_snapshot_completed_at) {
      return { kind: 'run', label: 'First backup in progress' };
    }
    if (this.serviceHealthy() === false) {
      return { kind: 'warn', label: 'Service degraded' };
    }
    return { kind: 'good', label: 'Backup healthy' };
  });

  protected readonly lastReceived = computed(() => {
    const received = this.organizations.selected()?.webhook_last_received_at;
    return received ? `Last change ${formatRelative(new Date(received))}` : 'No change received yet';
  });
}
