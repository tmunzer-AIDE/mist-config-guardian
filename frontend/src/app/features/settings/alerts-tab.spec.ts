import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AuthService, CurrentUser, UserRole } from '../../core/auth.service';
import { AlertChannel, AlertChannelList, AlertsService } from './alerts.service';
import { AlertsTab, parseRecipients } from './alerts-tab';
import { SETTINGS_TABS, matchSettingsTab } from './settings-page';

const CHANNEL: AlertChannel = {
  id: 'c1',
  name: 'Network team',
  kind: 'slack',
  enabled: true,
  recipients: [],
  url_host: 'hooks.slack.com',
  url_set: true,
  signing_secret_set: false,
  minimum_severity: 'warn',
  kinds: [],
  organization_ids: [],
  last_delivery_at: '2026-12-07T10:00:00Z',
  last_delivery_ok: false,
  last_delivery_detail: 'HTTP 404: no_service',
  created_at: '2026-12-07T09:00:00Z',
  updated_at: '2026-12-07T09:00:00Z',
};

const LIST: AlertChannelList = {
  items: [CHANNEL],
  kinds: [
    'impact',
    'restore',
    'approval',
    'webhook',
    'snapshot',
    'reconciliation',
    'credential',
    'critical',
  ],
  email_enabled: false,
  links_enabled: false,
};

interface TabInternals {
  openNew(): void;
  openEdit(channel: AlertChannel): void;
  patch(change: Record<string, unknown>): void;
  save(): Promise<void>;
  test(channel: AlertChannel): Promise<void>;
  formProblem(): string;
}

function signedIn(role: UserRole): CurrentUser {
  return {
    id: 'u1',
    email: 'a.osei@northwind.example',
    display_name: 'A. Osei',
    role,
    is_active: true,
    status: 'active',
    preferences: { timezone: 'UTC', clock: '24h', landing_page: 'overview' },
    mfa_enabled: true,
    passkey_count: 0,
  };
}

describe('AlertsTab', () => {
  let http: HttpTestingController | undefined;

  async function render(
    role: UserRole,
    list: AlertChannelList | null = LIST,
  ): Promise<ComponentFixture<AlertsTab>> {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    TestBed.inject(AuthService).applyUser(signedIn(role));
    const controller = TestBed.inject(HttpTestingController);
    http = controller;
    if (list) {
      const pending = TestBed.inject(AlertsService).load();
      controller.expectOne('/api/v1/settings/alert-channels').flush(list);
      await pending;
    }
    const fixture = TestBed.createComponent(AlertsTab);
    await fixture.whenStable();
    return fixture;
  }

  afterEach(() => {
    http?.verify();
    http = undefined;
    TestBed.resetTestingModule();
  });

  it('is a settings tab, reachable by its name', () => {
    expect(SETTINGS_TABS).toContain('alerts');
    expect(matchSettingsTab('notifications')).toBe('alerts');
  });

  it('reads recipients separated by commas, spaces or lines', () => {
    expect(parseRecipients(' a@x.io, b@x.io;\nc@x.io  ')).toEqual(['a@x.io', 'b@x.io', 'c@x.io']);
    expect(parseRecipients('  ')).toEqual([]);
  });

  it('gives a viewer a note and no controls', async () => {
    const fixture = await render('viewer', null);
    const element = fixture.nativeElement as HTMLElement;
    expect(element.textContent).toContain('managed by an administrator');
    expect(element.querySelector('button')).toBeNull();
  });

  it('lists channels with their failure as text, and warns when links are off', async () => {
    const fixture = await render('administrator', {
      ...LIST,
      items: [
        { ...CHANNEL, last_delivery_detail: '<img src=x onerror="window.__cg_alert_pwned = 1">' },
      ],
    });
    const element = fixture.nativeElement as HTMLElement;
    expect(element.textContent).toContain('Network team');
    expect(element.textContent).toContain('Slack · hooks.slack.com');
    expect(element.textContent).toContain('Failing');
    expect(element.textContent).toContain('PUBLIC_BASE_URL');
    expect(element.querySelector('img')).toBeNull();
  });

  it('creates an email channel with parsed recipients and only the chosen kinds', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openNew();
    tab.patch({ name: 'NOC', kind: 'email', recipients: 'noc@x.io, oncall@x.io' });
    tab.patch({ allKinds: false, kinds: ['impact'] });
    expect(tab.formProblem()).toBe('');
    const saving = tab.save();
    const request = http!.expectOne('/api/v1/settings/alert-channels');
    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({
      name: 'NOC',
      kind: 'email',
      enabled: true,
      recipients: ['noc@x.io', 'oncall@x.io'],
      minimum_severity: 'warn',
      kinds: ['impact'],
      organization_ids: [],
    });
    request.flush({
      ...CHANNEL,
      id: 'c2',
      name: 'NOC',
      kind: 'email',
      recipients: ['noc@x.io', 'oncall@x.io'],
    });
    await saving;
    expect(TestBed.inject(AlertsService).list()?.items.length).toBe(2);
  });

  it('keeps the stored URL when an edit leaves it blank', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openEdit(CHANNEL);
    tab.patch({ name: 'Network' });
    const saving = tab.save();
    const request = http!.expectOne('/api/v1/settings/alert-channels/c1');
    expect(request.request.method).toBe('PUT');
    expect(request.request.body.url).toBeUndefined();
    request.flush({ ...CHANNEL, name: 'Network' });
    await saving;
  });

  it('asks for the URL of a new chat channel', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openNew();
    tab.patch({ name: 'Ops', kind: 'teams' });
    expect(tab.formProblem()).toBe('Paste the webhook URL.');
  });

  it('reports a failed test with the destination answer', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    const testing = tab.test(CHANNEL);
    http!
      .expectOne('/api/v1/settings/alert-channels/c1/test')
      .flush({ ok: false, detail: 'HTTP 403: invalid_token', checked_at: '2026-12-07T11:00:00Z' });
    await testing;
    await fixture.whenStable();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('HTTP 403: invalid_token');
  });
});
