import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  output,
  viewChild,
} from '@angular/core';
import { Router, RouterLink } from '@angular/router';

import { AuthService } from '../core/auth.service';
import { OrganizationContextService } from '../core/organization-context.service';
import { SignOutService } from '../core/sign-out.service';
import { UiIcon } from '../shared/ui-icon';
import { NAV } from './nav';

/**
 * The phone's More dialog: what the desktop rail and top bar hold that the
 * bottom bar has no room for. The theme lives in Your account.
 */
@Component({
  selector: 'app-more-dialog',
  imports: [RouterLink, UiIcon],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './app-more-dialog.html',
})
export class AppMoreDialog {
  readonly unread = input(0);
  readonly openNotifications = output<void>();

  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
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
    this.dialog().nativeElement.showModal();
  }

  protected close(): void {
    this.dialog().nativeElement.close();
  }

  /** Native close, from Escape or `close()`: focus goes back to More. */
  protected onClosed(): void {
    this.opener?.focus();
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
