import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { inSentence, RestoreDialog } from './restore-dialog';
import { RestoreDialogService } from './restore-dialog.service';
import {
  action,
  item,
  operation,
  ORGANIZATION,
  polyfillDialog,
  preview,
} from './restore-fixtures.testing';
import { ApprovalRequest } from './restore.model';

const BASE = '/api/v1/organizations/org-1';
const AT = '2026-12-01T07:30:59.999Z';

function approval(status: ApprovalRequest['status']): ApprovalRequest {
  return {
    id: 'ap-1',
    restore_operation_id: 'op-1',
    status,
    triggered_rules: [{ rule: 'organization_scope', detail: 'It writes an organization object.' }],
    requested_by_email: 'alex.martin@example.com',
    decided_by_email: null,
    decided_at: null,
    decision_reason: null,
    expires_at: null,
    plan_hash: 'h',
    summary: '',
    object_count: 1,
    delete_count: 0,
    created_at: '2026-12-01T09:00:00Z',
  };
}

describe('RestoreDialog', () => {
  let fixture: ComponentFixture<RestoreDialog>;
  let http: HttpTestingController;
  let dialogs: RestoreDialogService;
  let element: HTMLElement;
  const organization = signal<typeof ORGANIZATION | null>(ORGANIZATION);
  let administrator = true;

  beforeEach(async () => {
    polyfillDialog();
    localStorage.clear();
    administrator = true;
    organization.set(ORGANIZATION);
    await TestBed.configureTestingModule({
      imports: [RestoreDialog],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: organization } },
        {
          provide: AuthService,
          useValue: {
            can: (role: string) => role !== 'administrator' || administrator,
            user: signal({
              email: 'alex.martin@example.com',
              preferences: { timezone: 'UTC', clock: '24h' },
            }),
          },
        },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    dialogs = TestBed.inject(RestoreDialogService);
    fixture = TestBed.createComponent(RestoreDialog);
    element = fixture.nativeElement as HTMLElement;
    fixture.detectChanges();
  });

  afterEach(() => {
    vi.useRealTimers();
    http.verify();
  });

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

  function button(label: string | RegExp): HTMLButtonElement {
    const found = Array.from(element.querySelectorAll<HTMLButtonElement>('button')).find(
      (candidate) => {
        const words = (candidate.textContent ?? '').replace(/\s+/g, ' ').trim();
        return typeof label === 'string' ? words === label : label.test(words);
      },
    );
    if (!found) throw new Error(`No button ${label}`);
    return found;
  }

  function open(
    choices = [
      {
        logical_object_id: 'obj-1',
        object_type: 'networktemplates',
        name: 'Campus access',
        at: AT,
        context: 'Changed today at 07:31 by sam. Restores it as it was just before.',
      },
    ],
  ): void {
    dialogs.open({ kind: 'restore', choices });
    fixture.detectChanges();
  }

  it('reviews, confirms with the stored token and follows the restore to its result', async () => {
    open();
    const first = http.expectOne(`${BASE}/restores/bundles/preview`);
    expect(first.request.body).toEqual({ logical_object_id: 'obj-1', at: AT });
    first.flush(
      preview({
        groups: {
          required: [item('obj-1')],
          recommended: [],
          optional: [
            item('obj-2', {
              group: 'optional',
              object_type: 'wlans',
              name: 'Corp',
              selected: false,
              selected_by_default: false,
              why: { kind: 'changed_since', by: 'obj-1', path: 'wlan_ids.0' },
            }),
          ],
          not_restorable: [],
        },
      }),
    );
    await settle();

    expect(text('.dialog-title')).toEqual(['Restore network template “Campus access”']);
    expect(text('.check strong')).toEqual(['Network template “Campus access”']);
    expect(element.textContent).toContain(
      'Network template “Campus access” uses it (wlan_ids.0) and it changed since',
    );
    expect(text('.dialog-foot .small')).toEqual(['0 creates · 1 update · 0 deletes']);

    // Ticking an optional object plans it too.
    const boxes = element.querySelectorAll<HTMLInputElement>('.check input');
    expect(boxes[0].disabled).toBe(true);
    boxes[1].click();
    const second = http.expectOne(`${BASE}/restores/bundles/preview`);
    expect(second.request.body.include).toEqual(['obj-2']);
    second.flush(
      preview({
        actions: [
          action('obj-1', 1),
          action('obj-2', 2, { object_type: 'wlans', object_name: 'Corp' }),
        ],
      }),
    );
    await settle();

    button('Continue').click();
    const create = http.expectOne(`${BASE}/restores/bundles`);
    expect(create.request.method).toBe('POST');
    expect(create.request.body).toEqual({ logical_object_id: 'obj-1', at: AT, include: ['obj-2'] });
    create.flush(operation('op-1'));
    await settle();

    expect(element.querySelector('.step[aria-current=step]')?.textContent).toContain('Confirm');
    // The organization's token can write, so it is offered first and nothing needs typing.
    expect(element.querySelector('.seg button[aria-pressed=true]')?.textContent?.trim()).toBe(
      'Organization token',
    );
    expect(element.textContent).toContain('…ab12');

    button('Restore 1 object').click();
    const prepare = http.expectOne(`${BASE}/restores/op-1/prepare`);
    expect(prepare.request.body).toEqual({});
    prepare.flush(
      operation('op-2', { baseline_snapshot_id: 'snap', prepared_until: '2099-01-01T00:00:00Z' }),
    );
    await settle();
    const execute = http.expectOne(`${BASE}/restores/op-2/execute`);
    execute.flush(operation('op-2', { status: 'running', started_at: '2026-12-01T09:01:00Z' }));
    await settle();

    expect(element.querySelector('.step[aria-current=step]')?.textContent).toContain('Result');
    expect(text('.tile .pill')).toEqual(['Running']);

    // It is read again until it ends, then its checks are read.
    await new Promise((resolve) => setTimeout(resolve, 2100));
    http.expectOne(`${BASE}/restores/op-2`).flush(
      operation('op-2', {
        status: 'completed',
        started_at: '2026-12-01T09:01:00Z',
        completed_at: '2026-12-01T09:01:30Z',
        actions: [action('obj-1', 1, { status: 'completed' })],
      }),
    );
    await settle();
    http
      .expectOne(`${BASE}/restores/op-2/verification`)
      .flush({
        verified: true,
        checks: [{ label: 'Read back', status: 'ok' }],
        post_snapshot_id: null,
        monitoring_session_ids: [],
      });
    await settle();

    expect(text('.tile .pill')).toEqual(['Restored and verified']);
    expect(text('.tile strong')).toContain('1 of 1 actions applied');
    expect(text('.result-table tbody td')).toEqual(['Updated']);
    expect(element.textContent).toContain('finished in 30 seconds');

    let changed = dialogs.changed();
    button('Done').click();
    expect(dialogs.request()).toBeNull();
    expect(dialogs.changed()).toBe(changed + 1);
  });

  it('shows the new plan when Mist moved since the review, before writing anything', async () => {
    open();
    http.expectOne(`${BASE}/restores/bundles/preview`).flush(preview());
    await settle();
    button('Continue').click();
    http.expectOne(`${BASE}/restores/bundles`).flush(operation('op-1'));
    await settle();

    button('Mist account').click();
    fixture.detectChanges();
    const [email, password] = Array.from(
      element.querySelectorAll<HTMLInputElement>('.dialog-body input'),
    );
    email.value = 'alex@example.com';
    email.dispatchEvent(new Event('input'));
    password.value = 'secret';
    password.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    button('Restore 1 object').click();
    const prepare = http.expectOne(`${BASE}/restores/op-1/prepare`);
    expect(prepare.request.body).toEqual({
      mist_login: { email: 'alex@example.com', password: 'secret' },
    });
    prepare.flush(
      operation('op-2', {
        baseline_snapshot_id: 'snap',
        prepared_until: '2099-01-01T00:00:00Z',
        actions: [
          action('obj-1', 1),
          action('obj-3', 2, { action: 'create', object_name: 'Lyon' }),
        ],
      }),
    );
    await settle();

    http.expectNone(`${BASE}/restores/op-2/execute`);
    expect(element.textContent).toContain('Mist changed since your review.');
    expect(text('.result-table tbody th')).toEqual([
      'Network template “Campus access”',
      'Network template “Lyon”',
    ]);
    // The backup kept the credential: the next press only queues the plan.
    button('Restore with the updated plan').click();
    http.expectOne(`${BASE}/restores/op-2/execute`).flush(operation('op-2', { status: 'queued' }));
    await settle();
    expect(text('.tile .pill')).toEqual(['Queued']);
    button('Close').click();
  });

  it('asks a second administrator when the policy needs one, and waits for the approval', async () => {
    open();
    http.expectOne(`${BASE}/restores/bundles/preview`).flush(preview({ approval_required: true }));
    await settle();
    expect(element.textContent).toContain('A second administrator must approve this restore');
    button('Continue').click();
    http
      .expectOne(`${BASE}/restores/bundles`)
      .flush(operation('op-1', { approval_required: true }));
    await settle();

    expect(button('Restore 1 object').disabled).toBe(true);
    button('Ask for approval').click();
    const asked = http.expectOne(`${BASE}/approvals`);
    expect(asked.request.body).toEqual({ restore_operation_id: 'op-1' });
    asked.flush(approval('pending'));
    await settle();

    expect(element.textContent).toContain('Waiting for a second administrator.');
    expect(button('Restore 1 object').disabled).toBe(true);
    expect(button('Close')).toBeTruthy();
  });

  it('asks for the values Mist masked and sends them with the plan', async () => {
    open();
    http.expectOne(`${BASE}/restores/bundles/preview`).flush(
      preview({
        preflight_errors: ['auth.psk of Corp was masked by Mist'],
        secrets_needed: [{ logical_object_id: 'obj-1', name: 'Corp', path: 'auth.psk' }],
      }),
    );
    await settle();
    expect(button('Continue').disabled).toBe(true);
    expect(text('.lbl')).toContain('Corp · auth.psk');

    const input = element.querySelector<HTMLInputElement>('input[type=password]')!;
    input.value = 'hunter22';
    input.dispatchEvent(new Event('change'));
    const typed = http.expectOne(`${BASE}/restores/bundles/preview`);
    expect(typed.request.body.secrets).toEqual([
      { logical_object_id: 'obj-1', path: 'auth.psk', value: 'hunter22' },
    ]);
    typed.flush(preview({ secrets_typed: [{ logical_object_id: 'obj-1', path: 'auth.psk' }] }));
    await settle();
    expect(button('Continue').disabled).toBe(false);
  });

  it('says why an object cannot be restored from here, without asking the server', async () => {
    open([
      {
        logical_object_id: 'obj-9',
        object_type: 'wlans',
        name: 'New SSID',
        at: AT,
        context: 'Created today.',
        unavailable: 'This change created it, and a restore does not delete objects.',
      } as never,
    ]);
    await settle();
    http.expectNone(`${BASE}/restores/bundles/preview`);
    expect(element.textContent).toContain('a restore does not delete objects');
    expect(button('Continue').disabled).toBe(true);
  });

  it('keeps the plan for an administrator when an operator plans it', async () => {
    administrator = false;
    open();
    http.expectOne(`${BASE}/restores/bundles/preview`).flush(preview());
    await settle();
    button('Continue').click();
    http.expectOne(`${BASE}/restores/bundles`).flush(operation('op-1'));
    await settle();
    expect(element.textContent).toContain('Only an administrator can run a restore.');
    expect(button('Restore 1 object').disabled).toBe(true);
  });

  it('keeps acronyms when a type is used inside a sentence', () => {
    expect(inSentence('Network template')).toBe('network template');
    expect(inSentence('WLAN template')).toBe('WLAN template');
    expect(inSentence('WxLAN rule')).toBe('WxLAN rule');
  });
});
