import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { NAV } from './nav';

/** The desktop rail: the app's mark and the destinations, with what waits there. */
@Component({
  selector: 'nav[app-rail]',
  imports: [RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'rail', id: 'rail', 'aria-label': 'Main' },
  templateUrl: './app-rail.html',
})
export class AppRail {
  /** Change groups whose critical impact has not recovered. */
  readonly ongoing = input(0);

  private readonly auth = inject(AuthService);

  /** Destinations, then Settings in a group of its own. */
  protected readonly groups = computed(() => {
    this.auth.user();
    const items = NAV.filter((item) => this.auth.can(item.role));
    return [items.filter((item) => item.path !== '/settings'), items.filter((item) => item.path === '/settings')];
  });

  }
