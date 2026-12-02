import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, withComponentInputBinding } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';

import { routes } from '../../app.routes';
import { AuthService, UserRole } from '../../core/auth.service';
import { RestoreDetailPage } from '../restore/restore-detail-page';
import { RestoresPage } from '../restore/restores-page';
import { ConfigurationPage } from '../configuration/configuration-page';

async function setup(role: UserRole): Promise<RouterTestingHarness> {
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter(routes, withComponentInputBinding()),
    ],
  });
  TestBed.inject(AuthService).applyUser({
    id: 'user-1',
    email: 'operator@example.test',
    display_name: 'Operator',
    role,
    is_active: true,
    status: 'active',
    mfa_enabled: false,
    passkey_count: 0,
    preferences: { timezone: 'UTC', clock: '24h', landing_page: 'history' },
  });
  return RouterTestingHarness.create();
}

describe('History and restore workspace routing', () => {
  it('sends old restore links to the restore they name', async () => {
    const harness = await setup('operator');
    for (const url of [
      '/history/restore?versions=v1,v2&operation=op1&step=plan#details',
      '/restore?operation=op1',
    ]) {
      const page = await harness.navigateByUrl(url, RestoreDetailPage);
      expect(TestBed.inject(Router).url).toBe('/restores/op1');
      expect(page.id()).toBe('op1');
    }
  });

  it('sends old restore links without a restore to the log', async () => {
    const harness = await setup('operator');
    await harness.navigateByUrl('/restore', RestoresPage);
    expect(TestBed.inject(Router).url).toBe('/restores');
    await harness.navigateByUrl('/history/restore?versions=v1', RestoresPage);
    expect(TestBed.inject(Router).url).toBe('/restores');
  });

  it('sends the old library address to Configuration with its object and versions', async () => {
    const harness = await setup('viewer');
    const page = await harness.navigateByUrl('/history?object=o1&a=v1&b=v2', ConfigurationPage);
    expect(TestBed.inject(Router).url).toBe('/configuration?object=o1&version=v1&compare=v2');
    expect(page.object()).toBe('o1');
    expect(page.version()).toBe('v1');
    expect(page.compare()).toBe('v2');
  });

  it('drops the old restore parameters when a viewer follows a library link', async () => {
    const harness = await setup('viewer');
    for (const url of ['/history?restore=1', '/history?versions=v1', '/history?operation=op1']) {
      await harness.navigateByUrl(url, ConfigurationPage);
      expect(TestBed.inject(Router).url).toBe('/configuration');
    }
  });

  it('rejects viewer restore access through legacy and direct links', async () => {
    const harness = await setup('viewer');
    for (const url of ['/history/restore', '/restore', '/restore/', '/restores', '/restores/op1']) {
      await harness.navigateByUrl(url);
      expect(TestBed.inject(Router).url).toBe('/');
      expect(harness.routeNativeElement?.querySelector('app-restore-page')).toBeNull();
    }
  });
});
