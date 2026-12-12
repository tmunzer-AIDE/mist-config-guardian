import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  ElementRef,
  inject,
  output,
  viewChild,
} from '@angular/core';
import { Router } from '@angular/router';

import { rememberFocus, restoreFocus } from '../core/focus';
import { Pill, TONE_KIND } from '../shared/status';
import { UiIcon } from '../shared/ui-icon';
import { ClockService } from '../core/clock.service';
import { AppNotification, NotificationService } from '../core/notification.service';
import { OrganizationContextService } from '../core/organization-context.service';

/**
 * Where a notification opens. A notification naming one restore, change or
 * outage opens that page; the remaining parameters stay query parameters.
 * Mirrors `alerts::app_path` in the backend, which builds the links in
 * alerts sent outside the app.
 */
export function notificationLink(
  target: string,
  params: Record<string, string>,
): { path: string; queryParams: Record<string, string> } {
  const { operation, change_group: changeGroup, tab, ...rest } = params;
  switch (target) {
    case 'restore':
      return operation
        ? { path: `/restores/${operation}`, queryParams: rest }
        : { path: '/restores', queryParams: rest };
    case 'impact':
      return changeGroup
        ? { path: `/impact/${changeGroup}`, queryParams: rest }
        : { path: '/impact', queryParams: rest };
    case 'changes':
      return changeGroup
        ? { path: `/changes/${changeGroup}`, queryParams: rest }
        : { path: '/changes', queryParams: rest };
    case 'history':
      return { path: '/configuration', queryParams: rest };
    case 'settings':
      return { path: tab ? `/settings/${tab}` : '/settings', queryParams: rest };
    case 'checks':
      return { path: '/checks', queryParams: {} };
    default:
      return { path: '/', queryParams: {} };
  }
}

@Component({
  selector: 'app-notification-drawer',
  imports: [Pill, UiIcon],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents', '(document:click)': 'onOutside($event)' },
  templateUrl: './notification-drawer.html',
})
export class NotificationDrawer {
  readonly closed = output<void>();

  private readonly router = inject(Router);
  private readonly organizations = inject(OrganizationContextService);
  protected readonly notifications = inject(NotificationService);
  private readonly clock = inject(ClockService);

  private readonly panel = viewChild.required<ElementRef<HTMLElement>>('panel');
  /** Whatever had focus when the drawer opened — the bell, normally. */
  private readonly opener = rememberFocus();

  constructor() {
    // The drawer declares itself modal, so it behaves as one: focus moves in
    // when it opens, and goes back to the opener when it closes.
    afterNextRender(() => this.panel().nativeElement.focus());
    inject(DestroyRef).onDestroy(() => restoreFocus(this.opener));
  }

  protected readonly rows = computed(() =>
    this.notifications.items().map((item) => ({
      ...item,
      at: this.clock.when(item.created_at),
      kind: TONE_KIND[item.severity],
      kindLabel: item.kind.charAt(0).toUpperCase() + item.kind.slice(1),
      unread: item.read_at === null,
    })),
  );

  protected async open(notification: AppNotification): Promise<void> {
    const organizationId = this.organizations.selected()?.id;
    if (organizationId && notification.read_at === null) {
      await this.notifications.markRead(organizationId, notification.id);
    }
    this.closed.emit();
    const link = notificationLink(notification.target, notification.target_params);
    await this.router.navigate([link.path], { queryParams: link.queryParams });
  }

  protected async markAllRead(): Promise<void> {
    const organizationId = this.organizations.selected()?.id;
    if (organizationId) {
      await this.notifications.markAllRead(organizationId);
    }
  }

  /** A click outside the popover closes it; the bell toggles it itself. */
  protected onOutside(event: MouseEvent): void {
    const target = event.target as Element;
    if (!this.panel().nativeElement.contains(target) && !target.closest?.('[aria-label^="Notifications"]')) {
      this.closed.emit();
    }
  }

  protected onKey(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      this.closed.emit();
    }
  }
}
