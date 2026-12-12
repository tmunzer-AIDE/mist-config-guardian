import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  output,
  viewChild,
} from '@angular/core';
import { Router, RouterLink } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { OrganizationContextService } from '../core/organization-context.service';
import { SignOutService } from '../core/sign-out.service';
import { Dialog } from '../shared/dialog';
import { NAV } from './nav';

/**
 * The phone's More dialog: what the desktop rail and top bar hold that the
 * bottom bar has no room for. Appearance lives in Your account.
 */
@Component({
  selector: 'app-more-dialog',
  imports: [RouterLink, Dialog],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './app-more-dialog.html',
})
export class AppMoreDialog {
  readonly unread = input(0);
  readonly openNotifications = output<void>();

  private readonly dialog = viewChild.required<Dialog>('dialog');
  private readonly router = inject(Router);
  protected readonly auth = inject(AuthService);
  protected readonly organizations = inject(OrganizationContextService);
  private readonly signOutService = inject(SignOutService);
  private opener: HTMLElement | null = null;

  protected readonly items = computed(() => {
    this.auth.user();
    return NAV.filter((item) => !item.bottomBar && this.auth.can(item.role));
  });

  open(opener: HTMLElement): void {
    this.opener = opener;
    this.dialog().open();
  }

  protected close(): void {
    this.dialog().close();
  }

  /** Focus goes back to More when the dialog closes. */
  protected onClosed(): void {
    if (this.opener?.isConnected) this.opener.focus();
    this.opener = null;
  }

  protected pick(id: string): void {
    this.organizations.select(id);
  }

  protected notifications(): void {
    this.close();
    this.openNotifications.emit();
  }

  protected async go(path: string): Promise<void> {
    this.close();
    await this.router.navigateByUrl(path);
  }

  protected async signOut(): Promise<void> {
    this.close();
    await this.signOutService.signOut();
  }
}
