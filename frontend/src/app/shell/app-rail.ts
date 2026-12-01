import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { formatRelative } from '../core/format';
import { OrganizationContextService } from '../core/organization-context.service';
import { UiIcon } from '../shared/ui-icon';
import { NAV } from './nav';

type Tone = 'good' | 'attention' | 'failed';

/**
 * The desktop sidebar: the app's mark, the primary navigation, and a footer
 * that says whether the backup is keeping up.
 */
@Component({
  selector: 'aside[app-rail]',
  imports: [RouterLink, RouterLinkActive, UiIcon],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'rail', 'aria-label': 'Sidebar' },
  templateUrl: './app-rail.html',
})
export class AppRail {
  /** Change groups whose critical impact has not recovered. */
  readonly ongoing = input(0);
  /** False when a service component is not healthy; null before the first check. */
  readonly serviceHealthy = input<boolean | null>(null);
  readonly buildLabel = input('');

  private readonly auth = inject(AuthService);
  private readonly organizations = inject(OrganizationContextService);

  protected readonly items = computed(() => {
    this.auth.user();
    return NAV.filter((item) => this.auth.can(item.role));
  });

  /** The footer's one-line verdict, with its marker tone. */
  protected readonly status = computed<{ tone: Tone; label: string }>(() => {
    const organization = this.organizations.selected();
    if (!organization) {
      return { tone: 'attention', label: 'No organization yet' };
    }
    if (organization.status !== 'verified' || organization.credential_error) {
      return { tone: 'failed', label: 'Mist token needs attention' };
    }
    if (!organization.initial_snapshot_completed_at) {
      return { tone: 'attention', label: 'First backup in progress' };
    }
    if (this.serviceHealthy() === false) {
      return { tone: 'attention', label: 'Service degraded' };
    }
    return { tone: 'good', label: 'Backup healthy' };
  });

  protected readonly lastReceived = computed(() => {
    const received = this.organizations.selected()?.webhook_last_received_at;
    return received ? `Last change received ${formatRelative(new Date(received))}` : 'No change received yet';
  });
}
