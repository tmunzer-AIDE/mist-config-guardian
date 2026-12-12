import { ChangeDetectionStrategy, Component, computed, inject, output } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { NAV } from './nav';

/** Under 820 px: up to four destinations and More, in place of the rail and status bar. */
@Component({
  selector: 'nav[app-mobile-nav]',
  imports: [RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'mobile-nav', id: 'mnav', 'aria-label': 'Main, compact' },
  template: `
    @for (item of items(); track item.path) {
      <a
        [routerLink]="item.path"
        routerLinkActive
        #link="routerLinkActive"
        [routerLinkActiveOptions]="{ exact: item.exact }"
        [attr.aria-current]="link.isActive ? 'page' : null"
        >{{ item.label }}</a
      >
    }
    <button type="button" aria-haspopup="dialog" (click)="more.emit($any($event.currentTarget))">More</button>
  `,
})
export class AppMobileNav {
  readonly more = output<HTMLElement>();
  private readonly auth = inject(AuthService);
  protected readonly items = computed(() => {
    this.auth.user();
    return NAV.filter((item) => item.bottomBar && this.auth.can(item.role));
  });
}
