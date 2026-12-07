import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AuthService, CurrentUser, UserRole } from '../../core/auth.service';
import { GitMirror, GitMirrorsService } from './git-mirrors.service';
import { GitTab, describe as describeMirror } from './git-tab';
import { ConfirmRequest } from './settings-dialogs';
import { SETTINGS_TABS, matchSettingsTab } from './settings-page';

const LAB: GitMirror = {
  organization_id: 'o1',
  organization_name: 'Lab',
  configured: true,
  enabled: true,
  url: 'https://github.com/acme/mist-config.git',
  branch: 'main',
  username: 'git',
  token_set: true,
  last_commit: 'e11255a6a07f27aa2ee47394cb1badb6d9c26289',
  last_sync_at: '2026-12-07T14:00:00Z',
  last_success_at: '2026-12-07T14:00:00Z',
  last_error: null,
  commits_pushed: 12,
  files: 240,
};
const OTHER: GitMirror = { organization_id: 'o2', organization_name: 'Other', configured: false };
const TOKEN = 'github_pat_7Qd3xR8pLm2VaKt9YbN4CzE6HfJ1sW0u';

interface TabInternals {
  open(mirror: GitMirror): void;
  patch(change: Record<string, unknown>): void;
  save(): Promise<void>;
  push(mirror: GitMirror): Promise<void>;
  requestRemove(mirror: GitMirror): void;
  formProblem(): string;
  form(): unknown;
  notice(): string;
  error(): string;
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

describe('GitTab', () => {
  let http: HttpTestingController | undefined;

  async function render(
    role: UserRole,
    items: GitMirror[] | null = [LAB, OTHER],
  ): Promise<ComponentFixture<GitTab>> {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    TestBed.inject(AuthService).applyUser(signedIn(role));
    const controller = TestBed.inject(HttpTestingController);
    http = controller;
    if (items) {
      const pending = TestBed.inject(GitMirrorsService).load();
      controller.expectOne('/api/v1/settings/git-mirrors').flush({ items });
      await pending;
    }
    const fixture = TestBed.createComponent(GitTab);
    await fixture.whenStable();
    return fixture;
  }

  afterEach(() => {
    http?.verify();
    http = undefined;
    TestBed.resetTestingModule();
  });

  it('is a settings tab, reachable by its name', () => {
    expect(SETTINGS_TABS).toContain('git');
    expect(matchSettingsTab('git-mirror')).toBe('git');
    // The link a failed push's notification carries.
    expect(matchSettingsTab('git')).toBe('git');
  });

  it('gives a viewer a note and no controls', async () => {
    const fixture = await render('viewer', null);
    const element = fixture.nativeElement as HTMLElement;
    expect(element.textContent).toContain('managed by an administrator');
    expect(element.querySelector('button')).toBeNull();
  });

  it('lists every organization with its repository and where its mirror stands', async () => {
    const fixture = await render('administrator', [
      LAB,
      OTHER,
      {
        ...LAB,
        organization_id: 'o3',
        organization_name: 'Branch',
        last_error: 'the server refused the credentials (HTTP 401)',
      },
    ]);
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('https://github.com/acme/mist-config.git');
    expect(text).toContain('Mirroring');
    expect(text).toContain('240 files');
    expect(text).toContain('Last commit e11255a');
    expect(text).toContain('Not set up');
    expect(text).toContain('Failing');
    expect(text).toContain('the server refused the credentials (HTTP 401)');
    const buttons = [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].map(
      (button) => button.textContent?.trim(),
    );
    expect(buttons.filter((label) => label === 'Set up')).toHaveLength(1);
    expect(buttons.filter((label) => label === 'Push now')).toHaveLength(2);
  });

  it('names each state a mirror can be in', () => {
    expect(describeMirror(OTHER).state).toBe('Not set up');
    expect(describeMirror({ ...LAB, enabled: false }).state).toBe('Paused');
    expect(describeMirror({ ...LAB, last_error: 'x' }).state).toBe('Failing');
    expect(
      describeMirror({ ...LAB, last_success_at: null, last_commit: null, files: 0 }).state,
    ).toBe('Waiting for its first push');
    expect(describeMirror({ ...LAB, files: 1 }).lines[0]).toContain('1 file');
    expect(describeMirror({ ...LAB, files: 1 }).lines[0]).not.toContain('1 files');
  });

  it('sets a mirror up and keeps nothing of the token', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.open(OTHER);
    expect(tab.formProblem()).toBe('Enter the repository URL.');
    tab.patch({ url: 'git@github.com:acme/other.git' });
    expect(tab.formProblem()).toContain('starts with https://');
    tab.patch({ url: ' https://github.com/acme/other.git ' });
    expect(tab.formProblem()).toBe('Enter an access token that can push.');
    tab.patch({ token: ` ${TOKEN} `, branch: ' ' });
    expect(tab.formProblem()).toBe('');

    const saving = tab.save();
    const request = http!.expectOne('/api/v1/organizations/o2/git-mirror');
    expect(request.request.method).toBe('PUT');
    expect(request.request.body).toEqual({
      url: 'https://github.com/acme/other.git',
      branch: 'main',
      username: 'git',
      enabled: true,
      token: TOKEN,
    });
    request.flush({
      ...OTHER,
      configured: true,
      enabled: true,
      url: 'https://github.com/acme/other.git',
      branch: 'main',
      username: 'git',
      token_set: true,
    });
    await saving;
    await fixture.whenStable();

    expect(tab.form()).toBeNull();
    expect(tab.notice()).toContain('Other is pushed within five minutes');
    const list = TestBed.inject(GitMirrorsService).list();
    expect(list?.[1].configured).toBe(true);
    expect(JSON.stringify(list)).not.toContain(TOKEN);
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).not.toContain(TOKEN);
    expect(text).toContain('Waiting for its first push');
  });

  it('leaves the stored token alone when the field is blank', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.open(LAB);
    expect(tab.formProblem()).toBe('');
    tab.patch({ enabled: false });
    const saving = tab.save();
    const request = http!.expectOne('/api/v1/organizations/o1/git-mirror');
    expect(request.request.body).toEqual({
      url: LAB.url,
      branch: 'main',
      username: 'git',
      enabled: false,
    });
    request.flush({ ...LAB, enabled: false });
    await saving;
    expect(tab.notice()).toContain('paused');
  });

  it('shows why a save was refused', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    tab.open(LAB);
    const saving = tab.save();
    http!
      .expectOne('/api/v1/organizations/o1/git-mirror')
      .flush(
        { detail: 'The URL must use https in production' },
        { status: 422, statusText: 'Unprocessable' },
      );
    await saving;
    expect(tab.error()).toBe('The URL must use https in production');
    expect(tab.form()).not.toBeNull();
  });

  it('pushes now and says what happened, also when the push fails', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    let pushing = tab.push(LAB);
    let request = http!.expectOne('/api/v1/organizations/o1/git-mirror/sync');
    expect(request.request.method).toBe('POST');
    request.flush({
      ...LAB,
      files: 241,
      ok: true,
      pushed_commits: 2,
      full: false,
      detail: 'Pushed 2 commits; the mirror holds 241 files.',
    });
    await pushing;
    expect(tab.notice()).toBe('Lab: Pushed 2 commits; the mirror holds 241 files.');
    const list = TestBed.inject(GitMirrorsService).list();
    expect(list?.[0].files).toBe(241);
    expect(list?.[0]).not.toHaveProperty('detail');

    pushing = tab.push(LAB);
    request = http!.expectOne('/api/v1/organizations/o1/git-mirror/sync');
    request.flush({
      ...LAB,
      last_error: 'the server could not be reached',
      ok: false,
      detail: 'the server could not be reached',
    });
    await pushing;
    await fixture.whenStable();
    expect(tab.error()).toBe('Lab was not pushed: the server could not be reached');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Failing');
  });

  it('removes a mirror only after confirmation, and says the repository is kept', async () => {
    const fixture = await render('administrator');
    const tab = fixture.componentInstance as unknown as TabInternals;
    const asked: ConfirmRequest[] = [];
    fixture.componentInstance.confirmRequested.subscribe((request) => asked.push(request));
    tab.requestRemove(LAB);
    expect(asked).toHaveLength(1);
    expect(asked[0].danger).toBe(true);
    expect(asked[0].detail).toContain('left as it is');
    http!.expectNone('/api/v1/organizations/o1/git-mirror');
    const running = asked[0].run();
    const request = http!.expectOne('/api/v1/organizations/o1/git-mirror');
    expect(request.request.method).toBe('DELETE');
    request.flush(null);
    await running;
    expect(TestBed.inject(GitMirrorsService).list()?.[0]).toEqual({
      organization_id: 'o1',
      organization_name: 'Lab',
      configured: false,
    });
  });
});
