import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { action, operation, ORGANIZATION } from './restore-fixtures.testing';
import { RestoresPage } from './restores-page';

const LIST = '/api/v1/organizations/org-1/restores';

describe('RestoresPage', () => {
  let fixture: ComponentFixture<RestoresPage>;
  let http: HttpTestingController;
  let element: HTMLElement;

  beforeEach(async () => {
    localStorage.clear();
    await TestBed.configureTestingModule({
      imports: [RestoresPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: signal(ORGANIZATION) } },
        { provide: AuthService, useValue: { can: () => true, user: signal(null) } },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(RestoresPage);
    element = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => http.verify());

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => setTimeout(resolve));
      await fixture.whenStable();
      fixture.detectChanges();
    }
  }

  function text(selector: string): string[] {
    return Array.from(element.querySelectorAll(selector)).map((node) =>
      (node.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  it('lists restores with their status, and hides drafts a backup replaced', async () => {
    fixture.detectChanges();
    expect(element.querySelectorAll('[data-slot=skeleton]').length).toBeGreaterThan(0);
    const request = http.expectOne((r) => r.url === LIST);
    expect(request.request.params.get('limit')).toBe('100');
    request.flush({
      items: [
        operation('op-3', {
          status: 'completed',
          credential_actor: 'admin@example.com',
          actions: [
            action('obj-1', 1, { status: 'completed' }),
            action('obj-2', 2, { object_name: 'Corp', object_type: 'wlans' }),
          ],
        }),
        operation('op-2', {
          approval_required: true,
          approval: {
            id: 'ap',
            restore_operation_id: 'op-2',
            status: 'pending',
            triggered_rules: [],
            requested_by_email: 'sam@example.com',
            decided_by_email: null,
            decided_at: null,
            decision_reason: null,
            expires_at: null,
            plan_hash: '',
            summary: '',
            object_count: 1,
            delete_count: 0,
            created_at: '2026-12-01T09:00:00Z',
          },
        }),
        operation('op-1', { status: 'superseded', superseded_by: 'op-2' }),
      ],
      total: 3,
    });
    await settle();

    expect(text('tbody td:first-child a')).toEqual([
      'Network template “Campus access” and 1 more',
      'Network template “Campus access”',
    ]);
    expect(text('td app-pill')).toEqual(['Restored', 'Waiting for approval']);
    expect(element.querySelector('tbody td:first-child a')?.getAttribute('href')).toBe('/restores/op-3');
    expect(element.textContent).toContain('1 restore waits for a second administrator.');

    element.querySelector<HTMLButtonElement>('#show-replaced')!.click();
    fixture.detectChanges();
    expect(text('td app-pill')).toEqual([
      'Restored',
      'Waiting for approval',
      'Replaced by a newer plan',
    ]);
  });

  it('says where a restore starts when there is none yet', async () => {
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({ items: [], total: 0 });
    await settle();
    expect(text('.blank .h3')).toEqual(['No restores yet']);
    expect(element.textContent).toContain('Revert this change');
  });

  it('offers to try again when the log cannot be read', async () => {
    fixture.detectChanges();
    http
      .expectOne((r) => r.url === LIST)
      .flush({ detail: 'down' }, { status: 503, statusText: 'Unavailable' });
    await settle();
    expect(element.textContent).toContain('The restores could not be loaded');
    element.querySelector<HTMLButtonElement>('[role=alert] button')!.click();
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({ items: [], total: 0 });
    await settle();
    expect(text('.blank .h3')).toEqual(['No restores yet']);
  });
});
