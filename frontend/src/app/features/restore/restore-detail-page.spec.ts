import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { RestoreDetailPage } from './restore-detail-page';
import { RestoreDialogService } from './restore-dialog.service';
import { action, operation, ORGANIZATION } from './restore-fixtures.testing';
import { ApprovalRequest } from './restore.model';
import { pageAction, pageTitle } from '../../shared/page-head.testing';

const BASE = '/api/v1/organizations/org-1';

function pending(requestedBy: string): ApprovalRequest {
  return {
    id: 'ap-1',
    restore_operation_id: 'op-1',
    status: 'pending',
    triggered_rules: [{ rule: 'organization_scope', detail: 'It writes an organization object.' }],
    requested_by_email: requestedBy,
    decided_by_email: null,
    decided_at: null,
    decision_reason: null,
    expires_at: '2026-12-02T09:00:00Z',
    plan_hash: 'h',
    summary: '',
    object_count: 1,
    delete_count: 0,
    created_at: '2026-12-01T09:00:00Z',
  };
}

describe('RestoreDetailPage', () => {
  let fixture: ComponentFixture<RestoreDetailPage>;
  let http: HttpTestingController;
  let element: HTMLElement;

  beforeEach(async () => {
    localStorage.clear();
    await TestBed.configureTestingModule({
      imports: [RestoreDetailPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: signal(ORGANIZATION) } },
        {
          provide: AuthService,
          useValue: {
            can: () => true,
            user: signal({ email: 'alex.martin@example.com', preferences: { timezone: 'UTC' } }),
          },
        },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(RestoreDetailPage);
    fixture.componentRef.setInput('id', 'op-1');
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

  function button(label: string): HTMLButtonElement {
    return Array.from(element.querySelectorAll<HTMLButtonElement>('button')).find(
      (candidate) => candidate.textContent?.trim() === label,
    )!;
  }

  it('lets another administrator approve a plan waiting for a second pair of eyes', async () => {
    fixture.detectChanges();
    http
      .expectOne(`${BASE}/restores/op-1`)
      .flush(
        operation('op-1', { approval_required: true, approval: pending('sam.leroy@example.com') }),
      );
    await settle();

    expect([pageTitle()]).toEqual(['Restore of network template “Campus access”']);
    expect(text('[data-status] app-pill')).toEqual(['Waiting for approval']);
    expect(element.textContent).toContain(
      'Organization-scoped objects: It writes an organization object.',
    );
    button('Approve').click();
    const decided = http.expectOne(`${BASE}/approvals/ap-1/approve`);
    expect(decided.request.body).toEqual({});
    decided.flush({
      ...pending('sam.leroy@example.com'),
      status: 'approved',
      decided_by_email: 'alex.martin@example.com',
    });
    await settle();
    expect(element.textContent).toContain('Approved by alex.martin@example.com');
    expect(button('Approve')).toBeUndefined();
  });

  it('does not offer the decision to the administrator who asked', async () => {
    fixture.detectChanges();
    http
      .expectOne(`${BASE}/restores/op-1`)
      .flush(
        operation('op-1', {
          approval_required: true,
          approval: pending('alex.martin@example.com'),
        }),
      );
    await settle();
    expect(button('Approve')).toBeUndefined();
    expect(element.textContent).toContain('Another administrator decides.');
  });

  it('continues a planned restore and undoes one that stopped part way', async () => {
    const dialogs = TestBed.inject(RestoreDialogService);
    fixture.detectChanges();
    http.expectOne(`${BASE}/restores/op-1`).flush(operation('op-1'));
    await settle();
    (pageAction('Continue the restore') as HTMLButtonElement).click();
    expect(dialogs.request()).toEqual({ kind: 'resume', operationId: 'op-1' });

    dialogs.closed(true);
    await settle();
    http.expectOne(`${BASE}/restores/op-1`).flush(
      operation('op-1', {
        status: 'compensation_available',
        compensation_available: true,
        started_at: '2026-12-01T09:01:00Z',
        actions: [
          action('obj-1', 1, { status: 'completed' }),
          action('obj-2', 2, { status: 'failed', error: 'Mist answered 400' }),
        ],
      }),
    );
    await settle();
    expect(text('td app-pill')).toEqual(['Applied', 'Failed']);
    expect(element.textContent).toContain('Mist answered 400');
    (pageAction('Undo this restore') as HTMLButtonElement).click();
    expect(dialogs.request()).toEqual({ kind: 'compensate', operationId: 'op-1' });
  });

  it('says plainly when the restore does not exist', async () => {
    fixture.detectChanges();
    http
      .expectOne(`${BASE}/restores/op-1`)
      .flush({ detail: 'Restore not found' }, { status: 404, statusText: 'Not Found' });
    await settle();
    expect(text('.blank .h3')).toEqual(['This restore was not found']);
  });
});
