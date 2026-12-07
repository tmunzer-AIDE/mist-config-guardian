import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AuthService, CurrentUser, UserRole } from '../../core/auth.service';
import { McpTab } from './mcp-tab';
import { McpToken, McpTokenList, McpTokensService } from './mcp-tokens.service';
import { ConfirmRequest, SecretReveal } from './settings-dialogs';
import { SETTINGS_TABS, matchSettingsTab } from './settings-page';

const TOKEN: McpToken = {
  id: 't1',
  name: 'Claude on my laptop',
  last_four: 'Xy9z',
  organization_ids: [],
  created_by: 'u1',
  expires_at: null,
  last_used_at: null,
  created_at: '2026-12-07T09:00:00Z',
};

const LIST: McpTokenList = { items: [TOKEN], endpoint: 'https://guardian.example.net/mcp' };
const SECRET = 'mcg_7Qd3xR8pLm2VaKt9YbN4CzE6HfJ1sW0uAbCdEfGhIjK';

interface TabInternals {
  openNew(): void;
  patch(change: Record<string, unknown>): void;
  save(): Promise<void>;
  requestRevoke(token: McpToken): void;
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

describe('McpTab', () => {
  let http: HttpTestingController | undefined;

  async function render(
    role: UserRole,
    list: McpTokenList | null = LIST,
  ): Promise<ComponentFixture<McpTab>> {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    TestBed.inject(AuthService).applyUser(signedIn(role));
    const controller = TestBed.inject(HttpTestingController);
    http = controller;
    if (list) {
      const pending = TestBed.inject(McpTokensService).load();
      controller.expectOne('/api/v1/settings/mcp-tokens').flush(list);
      await pending;
    }
    const fixture = TestBed.createComponent(McpTab);
    await fixture.whenStable();
    return fixture;
  }

  afterEach(() => {
    http?.verify();
    http = undefined;
    TestBed.resetTestingModule();
  });

  it('is a settings tab, reachable by its name', () => {
    expect(SETTINGS_TABS).toContain('mcp');
    expect(matchSettingsTab('ai-clients')).toBe('mcp');
  });

  it('gives a viewer a note and no controls', async () => {
    const fixture = await render('viewer', null);
    const element = fixture.nativeElement as HTMLElement;
    expect(element.textContent).toContain('managed by an administrator');
    expect(element.querySelector('button')).toBeNull();
  });

  it('shows where to connect and each token by its last characters only', async () => {
    const fixture = await render('administrator', {
      ...LIST,
      items: [
        TOKEN,
        { ...TOKEN, id: 't2', name: 'Old', expires_at: '2020-01-01T00:00:00Z', last_four: 'aaaa' },
        { ...TOKEN, id: 't3', name: 'Busy', last_used_at: '2026-12-07T10:00:00Z' },
      ],
    });
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('https://guardian.example.net/mcp');
    expect(text).toContain('mcg_…Xy9z');
    expect(text).toContain('Every organization');
    expect(text).toContain('Not used yet');
    expect(text).toContain('Expired');
    expect(text).toContain('In use');
    expect(text).toContain('read-only');
  });

  it('creates a token and hands its value to the one-time dialog, keeping none of it', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    const revealed: SecretReveal[] = [];
    fixture.componentInstance.secretRevealed.subscribe((reveal) => revealed.push(reveal));
    tab.openNew();
    expect(tab.formProblem()).toBe('Name the client this token is for.');
    tab.patch({ name: ' Cursor ', days: 0, allOrganizations: false, organizations: ['o1'] });
    expect(tab.formProblem()).toBe('');
    const saving = tab.save();
    const request = http!.expectOne('/api/v1/settings/mcp-tokens');
    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({
      name: 'Cursor',
      organization_ids: ['o1'],
      expires_in_days: null,
    });
    request.flush({ ...TOKEN, id: 't9', name: 'Cursor', organization_ids: ['o1'], token: SECRET });
    await saving;
    await fixture.whenStable();

    expect(revealed).toHaveLength(1);
    expect(revealed[0].value).toBe(SECRET);
    expect(revealed[0].endpoint).toBe('https://guardian.example.net/mcp');
    expect(revealed[0].note).toContain('digest');
    const list = TestBed.inject(McpTokensService).list();
    expect(list?.items.map((item) => item.name)).toEqual(['Cursor', 'Claude on my laptop']);
    expect(JSON.stringify(list)).not.toContain(SECRET);
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain(SECRET);
  });

  it('asks for an organization when not every one may be read', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.openNew();
    tab.patch({ name: 'x', allOrganizations: false });
    expect(tab.formProblem()).toBe('Pick at least one organization.');
  });

  it('revokes only after confirmation', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    const asked: ConfirmRequest[] = [];
    fixture.componentInstance.confirmRequested.subscribe((request) => asked.push(request));
    tab.requestRevoke(TOKEN);
    expect(asked).toHaveLength(1);
    expect(asked[0].danger).toBe(true);
    http!.expectNone('/api/v1/settings/mcp-tokens/t1');
    const running = asked[0].run();
    const request = http!.expectOne('/api/v1/settings/mcp-tokens/t1');
    expect(request.request.method).toBe('DELETE');
    request.flush(null);
    await running;
    expect(TestBed.inject(McpTokensService).list()?.items).toEqual([]);
  });
});
