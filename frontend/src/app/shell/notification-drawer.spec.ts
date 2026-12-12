import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AppNotification, NotificationService } from '../core/notification.service';
import { OrganizationContextService } from '../core/organization-context.service';
import { NotificationDrawer, notificationLink } from './notification-drawer';

const organizationStub = { selected: signal({ id: 'org-1', name: 'Northwind Retail', status: 'verified' }) };

function notification(id: string, title: string): AppNotification {
  return {
    id,
    kind: 'restore',
    severity: 'info',
    title,
    body: 'Body',
    target: 'restore',
    target_params: { operation: id },
    mandatory: false,
    read_at: null,
    created_at: '2026-09-08T09:00:00Z',
  };
}

/**
 * The notifications open as an Instrument popover: focus moves in, Escape
 * closes, and focus goes back out.
 */
describe('NotificationDrawer', () => {
  let fixture: ComponentFixture<NotificationDrawer>;
  let opener: HTMLButtonElement;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [NotificationDrawer],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: organizationStub as unknown as OrganizationContextService },
      ],
    }).compileComponents();
    TestBed.inject(NotificationService).items.set([notification('n1', 'Restore completed'), notification('n2', 'Restore failed')]);

    // The bell, standing in: it has focus when the drawer opens.
    opener = document.createElement('button');
    opener.textContent = 'Notifications';
    document.body.append(opener);
    opener.focus();

    fixture = TestBed.createComponent(NotificationDrawer);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  });

  afterEach(() => {
    opener.remove();
  });

  function panel(): HTMLElement {
    return (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>('.pop')!;
  }

  function buttons(): HTMLButtonElement[] {
    return Array.from(panel().querySelectorAll<HTMLButtonElement>('button'));
  }

  function key(target: HTMLElement, init: KeyboardEventInit): void {
    target.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...init }));
  }

  it('takes focus when it opens', () => {
    expect(document.activeElement).toBe(panel());
  });

  it('closes on Escape from anywhere inside', () => {
    const closed = vi.fn();
    fixture.componentInstance.closed.subscribe(closed);

    const inside = buttons()[0];
    inside.focus();
    key(inside, { key: 'Escape' });

    expect(closed).toHaveBeenCalledTimes(1);
  });

  it('gives focus back to the opener when it closes', () => {
    expect(document.activeElement).not.toBe(opener);

    fixture.destroy();

    expect(document.activeElement).toBe(opener);
  });
});

describe('notificationLink', () => {
  it('opens the page of the restore, change or outage a notification names', () => {
    expect(notificationLink('restore', { operation: 'op1', step: 'authorize' })).toEqual({
      path: '/restores/op1',
      queryParams: { step: 'authorize' },
    });
    expect(notificationLink('restore', {})).toEqual({ path: '/restores', queryParams: {} });
    expect(notificationLink('impact', { change_group: 'g1' })).toEqual({ path: '/impact/g1', queryParams: {} });
    expect(notificationLink('changes', { change_group: 'g1' })).toEqual({ path: '/changes/g1', queryParams: {} });
    expect(notificationLink('history', {})).toEqual({ path: '/configuration', queryParams: {} });
    expect(notificationLink('settings', { tab: 'alerts' })).toEqual({ path: '/settings/alerts', queryParams: {} });
    expect(notificationLink('overview', { anything: 'x' })).toEqual({ path: '/', queryParams: {} });
  });
});
