import { ChangeDetectionStrategy, Component, computed, inject, output } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { NAV } from './nav';

/** The phone's bottom bar: the main destinations and a More button. */
@Component({
  selector: 'nav[app-mobile-nav]',
  imports: [RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'mobile-nav', 'aria-label': 'Mobile primary' },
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
