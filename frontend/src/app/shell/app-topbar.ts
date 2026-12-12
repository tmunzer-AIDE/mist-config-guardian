import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { Router, RouterLink } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { OrganizationContextService } from '../core/organization-context.service';
import { SearchService } from '../core/search.service';
import { SignOutService } from '../core/sign-out.service';
import { ThemePicker } from '../shared/theme-picker';
import { UiIcon } from '../shared/ui-icon';
import { PageHeadService } from '../shared/page-head';
import { AppTimeBar } from './app-time-bar';
import { regionLabel } from '../core/organization.model';

type Menu = 'organization' | 'account' | null;

/**
 * The desktop top bar: the organization switcher, the jump box, notifications
 * and the account menu. Appearance lives inside the account menu.
 */
@Component({
  selector: 'header[app-topbar]',
  imports: [RouterLink, NgTemplateOutlet, UiIcon, AppTimeBar, ThemePicker],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'topbar', id: 'topbar',
    '(document:keydown)': 'onDocumentKey($event)',
    '(document:click)': 'onDocumentClick($event)',
  },
  templateUrl: './app-topbar.html',
})
export class AppTopbar {
  readonly unread = input(0);
  readonly serviceHealthy = input<boolean | null>(null);
  readonly buildLabel = input('');
  readonly notificationsOpen = input(false);
  /** The window and point-in-time controls, on the pages that follow them. */
  readonly timeControls = input(false);
  readonly openNotifications = output<void>();
  protected readonly head = inject(PageHeadService);

  private readonly router = inject(Router);
  protected readonly auth = inject(AuthService);
  protected readonly organizations = inject(OrganizationContextService);
  protected readonly search = inject(SearchService);
  private readonly signOutService = inject(SignOutService);

  private readonly jumpInput = viewChild<ElementRef<HTMLInputElement>>('jump');
  private readonly orgButton = viewChild<ElementRef<HTMLButtonElement>>('orgButton');
  private readonly accountButton = viewChild<ElementRef<HTMLButtonElement>>('accountButton');

  protected readonly menu = signal<Menu>(null);

  protected readonly organization = this.organizations.selected;
  protected readonly options = computed(() =>
    this.organizations.all().map((item) => ({
      id: item.id,
      name: item.name,
      verified: item.status === 'verified',
      meta: [
        item.cloud_region ? regionLabel(item.cloud_region) : null,
        item.status === 'verified' ? null : 'Token needs attention',
        item.initial_snapshot_completed_at ? null : 'First backup pending',
      ]
        .filter(Boolean)
        .join(' · '),
      current: item.id === this.organization()?.id,
    })),
  );

  protected toggle(menu: Exclude<Menu, null>): void {
    this.menu.update((open) => (open === menu ? null : menu));
    if (this.menu()) {
      // The first item takes focus, as in Kit's menus.
      setTimeout(() => {
        const id = menu === 'organization' ? 'org-menu' : 'account-menu';
        document.querySelector<HTMLElement>(`#${id} [role="menuitem"]`)?.focus();
      });
    }
  }

  /** A click outside an open menu closes it. */
  protected onDocumentClick(event: MouseEvent): void {
    if (this.menu() && !(event.target as Element).closest?.('.menu-anchor')) {
      this.menu.set(null);
    }
  }

  /** Close the open menu and give focus back to the button that opened it. */
  protected close(): void {
    const open = this.menu();
    this.menu.set(null);
    const button = open === 'organization' ? this.orgButton() : open === 'account' ? this.accountButton() : undefined;
    button?.nativeElement.focus();
  }

  protected pick(id: string): void {
    this.organizations.select(id);
    this.close();
  }

  protected onSearch(value: string): void {
    this.search.setQuery(value);
  }

  protected onSearchKey(event: KeyboardEvent): void {
    if (event.key === 'Enter') {
      void this.router.navigate(['/search'], { queryParams: { q: this.search.query() } });
    }
    if (event.key === 'Escape') {
      this.search.setQuery('');
      (event.target as HTMLInputElement).blur();
    }
  }

  /** Arrow keys move between the items of an open menu. */
  protected onMenuKey(event: KeyboardEvent): void {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    const menu = event.currentTarget as HTMLElement;
    const items = Array.from(menu.querySelectorAll<HTMLElement>('[role="menuitem"], [data-theme-switch] button'));
    const index = items.indexOf(document.activeElement as HTMLElement);
    event.preventDefault();
    items[(index + (event.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length]?.focus();
  }

  protected onDocumentKey(event: KeyboardEvent): void {
    if (event.key === 'Escape' && this.menu()) {
      event.preventDefault();
      this.close();
      return;
    }
    if (event.key.toLowerCase() === 'k' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      this.jumpInput()?.nativeElement.focus();
    }
  }

  protected async go(path: string): Promise<void> {
    this.menu.set(null);
    await this.router.navigateByUrl(path);
  }

  protected async signOut(): Promise<void> {
    this.menu.set(null);
    await this.signOutService.signOut();
  }
}
