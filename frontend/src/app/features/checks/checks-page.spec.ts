import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService, UserRole } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { NAV } from '../../shell/nav';
import { notificationLink } from '../../shell/notification-drawer';
import { ChecksPage, objectLabel } from './checks-page';
import { CheckFinding, CheckRule, Checks } from './checks.service';
import { pageAction, pageSub } from '../../shared/page-head.testing';

const ROOT = '/api/v1/organizations/org-1/policy';
const ROLES: UserRole[] = ['viewer', 'operator', 'administrator'];

function rule(
  id: string,
  severity: CheckRule['severity'],
  more: Partial<CheckRule> = {},
): CheckRule {
  return {
    id,
    title: `Title of ${id}`,
    severity,
    why: `Why ${id} matters.`,
    fix: `How to fix ${id}.`,
    object_type: 'wlans',
    scope: null,
    enabled: true,
    open: 0,
    ...more,
  };
}

function finding(id: string, ruleId: string, more: Partial<CheckFinding> = {}): CheckFinding {
  return {
    id,
    rule_id: ruleId,
    severity: 'warning',
    detail: 'Security is open, OWE is off and there is no guest portal.',
    object: { id: `obj-${id}`, type: 'wlans', scope: 'org', name: 'Lobby', site_name: null },
    first_seen_at: '2026-12-07T10:00:00Z',
    baseline: false,
    changed_by: 'Ada Lovelace',
    accepted: null,
    ...more,
  };
}

const STATE: Checks = {
  evaluated_at: '2026-12-07T15:00:00Z',
  counts: { critical: 1, warning: 1, info: 0, accepted: 1 },
  rules: [
    rule('wlan-legacy-encryption', 'critical', { open: 1 }),
    rule('wlan-open', 'warning', { open: 1 }),
    rule('org-idle-timeout', 'info', { enabled: false }),
  ],
  findings: [
    finding('f1', 'wlan-legacy-encryption', { severity: 'critical', detail: 'Security is WEP.' }),
    finding('f2', 'wlan-open', { baseline: true, changed_by: null }),
    finding('f3', 'wlan-open', {
      object: { id: 'obj-k', type: 'wlans', scope: 'site', name: 'Kiosk', site_name: 'HQ Paris' },
      accepted: { at: '2026-12-06T09:00:00Z', by: 'The operator', note: 'The kiosk needs it.' },
    }),
  ],
};

describe('ChecksPage', () => {
  let fixture: ComponentFixture<ChecksPage>;
  let http: HttpTestingController;
  let element: HTMLElement;

  async function render(role: UserRole, state: Checks | null = STATE): Promise<void> {
    await TestBed.configureTestingModule({
      imports: [ChecksPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: signal({ id: 'org-1' }) } },
        {
          provide: AuthService,
          useValue: {
            can: (minimum: UserRole) => ROLES.indexOf(role) >= ROLES.indexOf(minimum),
            user: signal(null),
          },
        },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ChecksPage);
    element = fixture.nativeElement as HTMLElement;
    await settle();
    if (state) {
      http.expectOne(ROOT).flush(state);
      await settle();
    }
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => setTimeout(resolve));
      await fixture.whenStable();
      fixture.detectChanges();
    }
  }

  function button(label: string, within: ParentNode = element): HTMLButtonElement | undefined {
    return Array.from(within.querySelectorAll('button')).find(
      (node) => (node.textContent ?? '').trim() === label,
    );
  }

  function text(): string {
    return (element.textContent ?? '').replace(/\s+/g, ' ');
  }

  afterEach(() => {
    // The two tests of plain functions render nothing.
    (http as HttpTestingController | undefined)?.verify();
    (http as HttpTestingController | undefined) = undefined;
    TestBed.resetTestingModule();
  });

  it('is in the navigation and is where a finding’s notification leads', () => {
    expect(NAV.find((item) => item.path === '/checks')?.role).toBe('viewer');
    expect(notificationLink('checks', {})).toEqual({ path: '/checks', queryParams: {} });
  });

  it('names an object by its kind, its name and its site', () => {
    const object = STATE.findings[0].object;
    expect(objectLabel(object)).toEqual({ kind: 'WLAN', name: 'Lobby' });
    expect(objectLabel({ ...object, site_name: 'HQ' }).kind).toBe('WLAN at HQ');
    expect(objectLabel({ ...object, type: 'settings', scope: 'org', name: 'Lab' })).toEqual({
      kind: 'Organization',
      name: 'Organization settings',
    });
    expect(
      objectLabel({ ...object, type: 'settings', scope: 'site', name: '', site_name: 'HQ' }),
    ).toEqual({ kind: 'Site settings', name: 'HQ' });
    expect(objectLabel({ ...object, type: 'webhooks', name: '' }).name).toBe('Unnamed webhook');
    expect(objectLabel({ ...object, type: null, name: null }).name).toBe('An object that is gone');
  });

  it('lists open findings, the accepted ones apart, and every rule', async () => {
    await render('viewer');
    const page = text();
    expect(pageSub()).toContain('Last read');
    expect(page).toContain('1 critical');
    expect(page).toContain('1 warning');
    expect(page).not.toContain('1 warnings');
    const rows = Array.from(element.querySelectorAll('#checks-findings-heading'))
      .map((heading) => heading.closest('section')!)
      .flatMap((section) => Array.from(section.querySelectorAll('[data-finding], [data-accepted]')));
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain('Title of wlan-legacy-encryption');
    expect(rows[0].textContent).toContain('Security is WEP.');
    expect(rows[0].textContent).toContain('after a change by Ada Lovelace');
    expect(rows[1].textContent).toContain('There since the checks first read it');
    expect(rows[0].querySelector('a')?.getAttribute('href')).toBe('/configuration?object=obj-f1');
    expect(page).toContain('Accepted');
    expect(page).toContain('WLAN at HQ Paris');
    expect(page).toContain('by The operator');
    expect(page).toContain('“The kiosk needs it.”');
    expect(page).toContain('2 of 3 on');
    // A viewer reads: no run, no accept, no reopen, and the switches are locked.
    expect(button('Run now')).toBeUndefined();
    expect(button('Accept')).toBeUndefined();
    expect(button('Reopen')).toBeUndefined();
    const switches = Array.from(element.querySelectorAll<HTMLButtonElement>('[role="switch"]'));
    expect(switches).toHaveLength(3);
    expect(switches.every((item) => item.disabled)).toBe(true);
    expect(switches.map((item) => item.getAttribute('aria-checked'))).toEqual([
      'true',
      'true',
      'false',
    ]);
  });

  it('explains a finding on request', async () => {
    await render('viewer');
    expect(text()).not.toContain('How to fix wlan-legacy-encryption.');
    button('Why and how to fix')!.click();
    await settle();
    expect(text()).toContain('Why wlan-legacy-encryption matters.');
    expect(text()).toContain('How to fix wlan-legacy-encryption.');
    button('Hide')!.click();
    await settle();
    expect(text()).not.toContain('How to fix wlan-legacy-encryption.');
  });

  it('says so when nothing is found, and when nothing was read yet', async () => {
    await render('viewer', {
      ...STATE,
      findings: [],
      counts: { critical: 0, warning: 0, info: 0, accepted: 0 },
    });
    expect(text()).toContain('Nothing found');
    expect(text()).toContain('2 of 3 rules are on');
    TestBed.resetTestingModule();
    await render('viewer', {
      ...STATE,
      evaluated_at: null,
      findings: [],
      counts: { critical: 0, warning: 0, info: 0, accepted: 0 },
    });
    expect(text()).toContain('Not read yet');
  });

  it('lets an operator run the checks, accept a finding with a note, and reopen one', async () => {
    await render('operator');
    (pageAction('Run now') as HTMLButtonElement).click();
    await settle();
    const run = http.expectOne(`${ROOT}/evaluate`);
    expect(run.request.method).toBe('POST');
    run.flush(STATE);
    await settle();

    button('Accept')!.click();
    await settle();
    const input = element.querySelector<HTMLInputElement>('[data-accept-form] input')!;
    input.value = ' Lab only ';
    input.dispatchEvent(new Event('input'));
    button('Accept this finding')!.click();
    await settle();
    const accept = http.expectOne(`${ROOT}/findings/f1/acceptance`);
    expect(accept.request.method).toBe('PUT');
    expect(accept.request.body).toEqual({ note: 'Lab only' });
    accept.flush({
      ...STATE,
      counts: { critical: 0, warning: 1, info: 0, accepted: 2 },
      findings: [
        STATE.findings[1],
        {
          ...STATE.findings[0],
          accepted: { at: '2026-12-07T15:01:00Z', by: 'Me', note: 'Lab only' },
        },
        STATE.findings[2],
      ],
    });
    await settle();
    expect(element.querySelector('[data-accept-form]')).toBeNull();
    expect(text()).toContain('“Lab only”');
    expect(text()).not.toContain('1 critical');

    button('Reopen')!.click();
    await settle();
    const reopen = http.expectOne(`${ROOT}/findings/f1/acceptance`);
    expect(reopen.request.method).toBe('DELETE');
    reopen.flush(STATE);
    await settle();
    expect(text()).toContain('1 critical');
    // Operators do not switch rules.
    expect(
      Array.from(element.querySelectorAll<HTMLButtonElement>('[role="switch"]')).every(
        (item) => item.disabled,
      ),
    ).toBe(true);
  });

  it('lets an administrator switch a rule, and shows why a write was refused', async () => {
    await render('administrator');
    const switches = Array.from(element.querySelectorAll<HTMLButtonElement>('[role="switch"]'));
    switches[1].click();
    await settle();
    const off = http.expectOne(`${ROOT}/rules/wlan-open`);
    expect(off.request.body).toEqual({ enabled: false });
    off.flush({
      ...STATE,
      rules: STATE.rules.map((item) =>
        item.id === 'wlan-open' ? { ...item, enabled: false, open: 0 } : item,
      ),
      findings: [STATE.findings[0]],
      counts: { critical: 1, warning: 0, info: 0, accepted: 0 },
    });
    await settle();
    expect(text()).toContain('1 of 3 on');
    expect(element.querySelectorAll('[data-finding], [data-accepted]')).toHaveLength(1);

    Array.from(element.querySelectorAll<HTMLButtonElement>('[role="switch"]'))[2].click();
    await settle();
    const on = http.expectOne(`${ROOT}/rules/org-idle-timeout`);
    expect(on.request.body).toEqual({ enabled: true });
    on.flush({ detail: 'Rule not found' }, { status: 404, statusText: 'Not Found' });
    await settle();
    expect(element.querySelector('[role="alert"]')?.textContent).toContain('Rule not found');
    // The page keeps what it had.
    expect(text()).toContain('1 of 3 on');
  });

  it('offers to try again when the checks cannot be loaded', async () => {
    await render('viewer', null);
    http.expectOne(ROOT).flush(null, { status: 500, statusText: 'Server Error' });
    await settle();
    expect(text()).toContain('The checks could not be loaded');
    button('Try again')!.click();
    await settle();
    http.expectOne(ROOT).flush(STATE);
    await settle();
    expect(element.querySelectorAll('[data-finding], [data-accepted]')).toHaveLength(3);
  });
});
