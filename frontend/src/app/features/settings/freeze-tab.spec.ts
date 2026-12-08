import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AuthService, CurrentUser, UserRole } from '../../core/auth.service';
import { FreezeService, FreezeWindow } from '../../core/freeze.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { FreezeTab, describe as describeFreeze } from './freeze-tab';
import { ConfirmRequest } from './settings-dialogs';
import { SETTINGS_TABS, matchSettingsTab } from './settings-page';

const ROOT = '/api/v1/settings/freeze-windows';

function freeze(change: Partial<FreezeWindow> = {}): FreezeWindow {
  return {
    id: 'f1',
    name: 'Year-end close',
    note: 'Finance closes the books',
    starts_at: '2026-12-24T18:00:00Z',
    ends_at: '2027-01-02T08:00:00Z',
    organization_ids: [],
    phase: 'active',
    changes: 2,
    created_at: '2026-12-01T09:00:00Z',
    updated_at: '2026-12-01T09:00:00Z',
    ...change,
  };
}

interface TabInternals {
  openNew(): void;
  openEdit(window: FreezeWindow): void;
  patch(change: Record<string, unknown>): void;
  save(): Promise<void>;
  requestEnd(window: FreezeWindow): void;
  requestDelete(window: FreezeWindow): void;
  formProblem(): string;
  form(): { from: string; to: string; id: string | null } | null;
  notice(): string;
  error(): string;
}

function signedIn(role: UserRole, timezone = 'UTC'): CurrentUser {
  return {
    id: 'u1',
    email: 'a.osei@northwind.example',
    display_name: 'A. Osei',
    role,
    is_active: true,
    status: 'active',
    preferences: { timezone, clock: '24h', landing_page: 'overview' },
    mfa_enabled: true,
    passkey_count: 0,
  };
}

describe('FreezeTab', () => {
  let http: HttpTestingController | undefined;
  const organizations = {
    all: signal([
      { id: 'o1', name: 'Lab' },
      { id: 'o2', name: 'Stores' },
    ]),
    // No organization is selected, so the service reads nothing for the pages that show changes.
    selected: signal(null),
  };

  async function render(
    role: UserRole,
    items: FreezeWindow[] | null = [freeze()],
    timezone = 'UTC',
  ): Promise<ComponentFixture<FreezeTab>> {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: OrganizationContextService, useValue: organizations },
      ],
    });
    TestBed.inject(AuthService).applyUser(signedIn(role, timezone));
    const controller = TestBed.inject(HttpTestingController);
    http = controller;
    if (items) {
      const pending = TestBed.inject(FreezeService).load();
      controller.expectOne(ROOT).flush({ items });
      await pending;
    }
    const fixture = TestBed.createComponent(FreezeTab);
    await fixture.whenStable();
    return fixture;
  }

  afterEach(() => {
    http?.verify();
    http = undefined;
    TestBed.resetTestingModule();
  });

  it('is a settings tab, reachable by its name', () => {
    expect(SETTINGS_TABS).toContain('freeze');
    expect(matchSettingsTab('change-freezes')).toBe('freeze');
    expect(matchSettingsTab('freeze')).toBe('freeze');
  });

  it('gives a viewer a note and no controls', async () => {
    const fixture = await render('viewer', null);
    const element = fixture.nativeElement as HTMLElement;
    expect(element.textContent).toContain('declared by an administrator');
    expect(element.querySelector('button')).toBeNull();
  });

  it('lists each freeze with its period, what it covers and the changes made during it', async () => {
    const fixture = await render('administrator', [
      freeze({ id: 'f3', name: 'Audit', phase: 'scheduled', changes: 0, organization_ids: ['o2'] }),
      freeze(),
      freeze({ id: 'f2', name: 'Summer', note: '', phase: 'ended', changes: 0 }),
    ]);
    const element = fixture.nativeElement as HTMLElement;
    const text = (element.textContent ?? '').replace(/\s+/g, ' ');
    // The comma after the weekday depends on the runtime's locale data.
    expect(text).toMatch(/Thu,? 24 Dec 2026, 18:00 to Sat,? 2 Jan 2027, 08:00/);
    expect(text).toContain('Finance closes the books');
    expect(text).toContain('Every organization');
    expect(text).toContain('Stores');
    expect(text).toContain('In effect');
    expect(text).toContain('2 changes so far');
    expect(text).toContain('Scheduled');
    expect(text).toContain('No change was made');
    expect(text).toContain('Times in UTC');
    const buttons = [...element.querySelectorAll('button')].map((b) => b.textContent?.trim());
    // Only a freeze in effect can be ended early.
    expect(buttons.filter((label) => label === 'End now')).toHaveLength(1);
    expect(buttons.filter((label) => label === 'Edit')).toHaveLength(3);
  });

  it('words the changes of a freeze by where it stands', () => {
    expect(describeFreeze(freeze({ changes: 1 })).seen).toBe('1 change so far');
    expect(describeFreeze(freeze({ changes: 0 })).seen).toBe('No change so far');
    expect(describeFreeze(freeze({ phase: 'ended', changes: 3 })).seen).toBe(
      '3 changes made during it',
    );
    expect(describeFreeze(freeze({ phase: 'scheduled', changes: 0 })).seen).toBe('');
  });

  it('declares a freeze in the account zone and says what is refused before sending', async () => {
    const fixture = await render('administrator', [], 'Europe/Paris');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openNew();
    expect(tab.formProblem()).toBe('Give the freeze a name, such as Year-end close.');
    tab.patch({ name: ' Peak week ', from: '2099-11-23T08:00', to: '2099-11-23T08:00' });
    expect(tab.formProblem()).toBe('The freeze must end after it starts.');
    tab.patch({ to: '2020-01-01T00:00', from: '2019-12-31T00:00' });
    expect(tab.formProblem()).toBe('The freeze must end in the future.');
    tab.patch({ from: '2099-11-23T08:00', to: '2101-11-30T08:00' });
    expect(tab.formProblem()).toBe('A freeze can last a year at most.');
    tab.patch({ to: '2099-11-30T08:00', allOrganizations: false });
    expect(tab.formProblem()).toBe('Pick at least one organization.');
    tab.patch({ organizations: ['o2'], note: ' Black Friday ' });
    expect(tab.formProblem()).toBe('');

    const saving = tab.save();
    const request = http!.expectOne({ method: 'POST', url: ROOT });
    // 08:00 in Paris in November is 07:00 UTC.
    expect(request.request.body).toEqual({
      name: 'Peak week',
      note: 'Black Friday',
      starts_at: '2099-11-23T07:00:00.000Z',
      ends_at: '2099-11-30T07:00:00.000Z',
      organization_ids: ['o2'],
    });
    request.flush(freeze({ id: 'f9', name: 'Peak week', phase: 'scheduled', changes: 0 }));
    await saving;
    expect(tab.form()).toBeNull();
    expect(tab.notice()).toBe('Peak week is scheduled. Changes made during it are announced.');
  });

  it('opens a freeze for editing with its own times, and shows why a save was refused', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openEdit(freeze());
    expect(tab.form()).toMatchObject({
      id: 'f1',
      from: '2026-12-24T18:00',
      to: '2027-01-02T08:00',
    });
    const saving = tab.save();
    http!
      .expectOne({ method: 'PUT', url: `${ROOT}/f1` })
      .flush(
        { detail: 'An organization in organization_ids does not exist' },
        { status: 422, statusText: 'Unprocessable Entity' },
      );
    await saving;
    expect(tab.error()).toBe('An organization in organization_ids does not exist');
    expect(tab.form()).not.toBeNull();
  });

  it('asks before ending a freeze early or deleting one', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    const requests: ConfirmRequest[] = [];
    fixture.componentInstance.confirmRequested.subscribe((request) => requests.push(request));

    tab.requestEnd(freeze());
    expect(requests[0].title).toBe('End Year-end close now?');
    expect(requests[0].danger).toBe(false);
    http!.expectNone({ method: 'PUT', url: `${ROOT}/f1` });
    const ending = requests[0].run();
    const end = http!.expectOne({ method: 'PUT', url: `${ROOT}/f1` });
    expect(Object.keys(end.request.body as object)).toEqual(['ends_at']);
    end.flush(freeze({ phase: 'ended' }));
    await ending;
    expect(tab.notice()).toBe('Year-end close has ended.');

    tab.requestDelete(freeze({ phase: 'ended' }));
    expect(requests[1].danger).toBe(true);
    const deleting = requests[1].run();
    http!.expectOne({ method: 'DELETE', url: `${ROOT}/f1` }).flush(null);
    await deleting;
    expect(tab.notice()).toBe('Year-end close deleted.');
    await fixture.whenStable();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain(
      'No freeze has been declared.',
    );
  });
});
