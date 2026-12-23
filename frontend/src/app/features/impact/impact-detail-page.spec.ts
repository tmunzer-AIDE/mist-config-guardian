import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { OutageDetail, OutageSite } from '../../core/outage.model';
import { detail, outage, summary } from '../changes/change-fixtures.testing';
import { RestoreDialogService } from '../restore/restore-dialog.service';
import { ImpactDetailPage } from './impact-detail-page';
import { pageAction, pageSub, pageTitle } from '../../shared/page-head.testing';

const BASE = '/api/v1/organizations/org-1';

function site(overrides: Partial<OutageSite> = {}): OutageSite {
  return {
    site_id: 'site-paris',
    site_name: 'Paris HQ',
    status: 'active',
    checks: 4,
    pushed_at: '2026-09-07T09:12:40Z',
    next_check_at: '2026-09-07T10:00:00Z',
    last_error: null,
    grade: 'likely',
    flagged: 'likely',
    flagged_at: '2026-09-07T09:15:00Z',
    recovered_at: null,
    onset: '2026-09-07T09:13:00Z',
    reason: 'AP disconnected on 3 devices after the push.',
    overlapping: false,
    devices: [{ device_type: 'switch', device_mac: 'aa01' }],
    scope: [],
    signals: [
      {
        metric: 'switch-health',
        effect: 'switch_ports',
        grade: 'likely',
        before: 0.012,
        after: 0.214,
        classifier: 'PoE power',
        degraded_since: '2026-09-07T09:13:00Z',
        tests: [
          { test: 'magnitude', outcome: 'passed' },
          { test: 'control_group', outcome: 'failed' },
          { test: 'exclusivity', outcome: 'not_measured' },
        ],
      },
    ],
    device_evidence: [
      {
        event_type: 'AP disconnected',
        device_mac: 'd4:20:b0:aa:00:01',
        at: '2026-09-07T09:13:20Z',
      },
    ],
    client_evidence: [{ effect: 'wlan_access', kind: 'auth_failures', before: 4, after: 38 }],
    expected: [],
    ...overrides,
  };
}

function impact(overrides: Partial<OutageDetail> = {}): OutageDetail {
  return {
    ...outage('cg1'),
    message: null,
    overlapping_change_group_ids: ['cg7'],
    site_details: [
      site(),
      site({
        site_id: 'site-lille',
        site_name: 'Lille',
        status: 'final',
        grade: 'no_impact',
        flagged: null,
        flagged_at: null,
        onset: null,
        reason: 'The signals this change can move did not degrade.',
        signals: [],
        device_evidence: [],
        client_evidence: [],
      }),
    ],
    feedback_entries: [],
    ...overrides,
  };
}

describe('ImpactDetailPage', () => {
  let fixture: ComponentFixture<ImpactDetailPage>;
  let http: HttpTestingController;
  let element: HTMLElement;
  let operator: boolean;
  let opened: unknown[];

  beforeEach(async () => {
    localStorage.clear();
    operator = true;
    opened = [];
    await TestBed.configureTestingModule({
      imports: [ImpactDetailPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: signal({ id: 'org-1' }) } },
        { provide: AuthService, useValue: { can: () => operator, user: signal(null) } },
        {
          provide: RestoreDialogService,
          useValue: { open: (request: unknown) => opened.push(request) },
        },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ImpactDetailPage);
    fixture.componentRef.setInput('id', 'cg1');
    element = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => http.verify());

  async function settle(): Promise<void> {
    for (let i = 0; i < 4; i++) {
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
    const found = Array.from(element.querySelectorAll('button')).find(
      (node) => (node.textContent ?? '').trim() === label,
    );
    if (!found) throw new Error(`No button ${label}`);
    return found as HTMLButtonElement;
  }

  async function open(value: OutageDetail = impact()): Promise<void> {
    fixture.detectChanges();
    expect(element.querySelectorAll('[data-slot=skeleton]').length).toBeGreaterThan(0);
    http.expectOne(`${BASE}/outages/cg1`).flush(value);
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg1`)
      .flush(
        detail(
          summary('cg1', '2026-09-07T09:12:00Z', 'none', { title: 'Network template updated' }),
          {
            affected_devices: [
              {
                device_mac: 'd420b0aa0001',
                device_name: 'AP-Lobby',
                device_type: 'ap',
                site_mist_id: 'site-paris',
              },
            ],
          },
        ),
      );
    await settle();
    for (const id of value.overlapping_change_group_ids) {
      http
        .expectOne((r) => r.url === `${BASE}/change-groups/${id}`)
        .flush(detail(summary(id, '2026-09-07T09:00:00Z', 'none', { title: 'WLAN updated' })));
    }
    await settle();
  }

  it('names the port of a port event and the ports the change touched', async () => {
    await open(
      impact({
        overlapping_change_group_ids: [],
        site_details: [
          site({
            signals: [],
            client_evidence: [],
            scope: [
              {
                effect: 'switch_ports',
                ports: ['1/1/11', '1/1/12'],
                disabled_ports: ['1/1/12'],
                object: {
                  logical_object_id: 'o1',
                  object_type: 'devices',
                  object_name: 'YYZ-6200',
                },
              },
            ],
            device_evidence: [
              {
                event_type: 'SW_PORT_DOWN',
                device_mac: '34c515513120',
                device_name: 'YYZ-6200',
                port: '1/1/11',
                at: '2026-09-07T09:13:20Z',
              },
              // Recorded before ports were kept.
              {
                event_type: 'SW_PORT_DOWN',
                device_mac: '34c515513120',
                at: '2026-09-07T09:14:20Z',
              },
              {
                event_type: 'SW_DISCONNECTED',
                device_mac: '34c515513120',
                at: '2026-09-07T09:15:20Z',
              },
            ],
          }),
        ],
      }),
    );
    expect(text('[data-changed-ports]')).toContain(
      'The change touched ports 1/1/11 and 1/1/12 (disabled) on YYZ-6200.',
    );
    const rows = Array.from(element.querySelectorAll('.tbl')[0].querySelectorAll('tbody tr')).map(
      (row) => Array.from(row.children).map((cell) => (cell.textContent ?? '').trim()),
    );
    expect(rows.map((row) => row.slice(0, 3))).toEqual([
      ['YYZ-6200', 'SW_PORT_DOWN', '1/1/11'],
      ['34c515513120', 'SW_PORT_DOWN', 'Not recorded'],
      ['34c515513120', 'SW_DISCONNECTED', ''],
    ]);
  });

  it('says what each device event is held against, and lists the ones that are not with the reason', async () => {
    const template = { logical_object_id: 'o1', object_type: 'networktemplates', object_name: 'New_LD' };
    await open(
      impact({
        flagged: null,
        state: 'withdrawn',
        grade: 'likely',
        site_details: [
          site({
            signals: [],
            client_evidence: [],
            device_evidence: [
              {
                event_type: 'SW_PORT_DOWN',
                device_mac: '34c515513120',
                device_name: 'YYZ-6200',
                port: '1/1/11',
                at: '2026-09-07T09:13:20Z',
                ended_at: '2026-09-07T09:20:00Z',
                rule: 'changed_port',
                object: { logical_object_id: 'o2', object_type: 'devices', object_name: 'YYZ-6200' },
                effect: 'switch_ports',
                paths: ['port_config.1/1/11.usage'],
              },
            ],
          }),
          site({
            site_id: 'site-lille',
            site_name: 'Lille',
            status: 'final',
            grade: 'no_impact',
            flagged: null,
            flagged_at: null,
            onset: null,
            withdrawn: 'likely',
            withdrawn_at: '2026-09-07T11:00:00Z',
            reason: 'The signals this change can move did not degrade.',
            signals: [],
            client_evidence: [],
            device_evidence: [],
            discounted_evidence: [
              {
                event_type: 'SW_PORT_DOWN',
                device_mac: 'd4e053b1a800',
                device_name: 'CX6405',
                port: '1/3/3',
                at: '2026-09-07T09:23:56Z',
                rule: 'any_port',
                discount: 'port_not_changed',
                object: template,
                effect: 'switch_ports',
                paths: ['networks.test.subnet', 'networks.test.subnet6', 'networks.test.vlan_id'],
              },
              {
                event_type: 'AP_DISCONNECTED',
                device_mac: 'd420b0aa0001',
                at: '2026-09-07T09:25:00Z',
                rule: 'received_push',
                discount: 'already_happening',
                object: template,
              },
            ],
          }),
        ],
      }),
    );
    expect(text('[data-held]')).toEqual([
      'YYZ-6200 · port_config.1/1/11.usage: a port this change set',
    ]);
    expect(element.querySelector('[data-held]')?.parentElement?.textContent).toContain('ended');
    expect(text('[data-withdrawn]')[0]).toContain('flagged as likely here until');
    expect(text('[data-withdrawn]')[0]).toContain('The flag was withdrawn');
    const seen = Array.from(element.querySelectorAll('[data-seen] tbody tr')).map((row) =>
      Array.from(row.children).map((cell) => (cell.textContent ?? '').replace(/\s+/g, ' ').trim()),
    );
    expect(seen.map((row) => [row[0], row[1], row[2], row[4]])).toEqual([
      [
        'CX6405',
        'SW_PORT_DOWN',
        '1/3/3',
        'Not on a port this change set read against New_LD · networks.test.subnet, networks.test.subnet6 and 1 more: a port this change did not set',
      ],
      [
        'AP-Lobby',
        'AP_DISCONNECTED',
        '',
        'Already happening before the change read against New_LD: a device that received this change',
      ],
    ]);
  });

  it('keeps the port column away when no evidence is about a port', async () => {
    await open();
    expect(text('.tbl thead th')).not.toContain('Port');
  });

  it('shows what happened at each flagged site, with the tests behind the verdict', async () => {
    await open();
    expect([pageTitle()]).toEqual(['Network template updated']);
    expect(text('app-pill')[0]).toMatch(/^Likely impact · ongoing for /);
    expect(pageSub()).toContain('Paris HQ · changed');
    expect(text('[id^=site-]')).toEqual(['What happened at Paris HQ']);
    // The device evidence names the AP the change reached.
    expect(text('tbody th')).toContain('AP-Lobby');
    const signal = text('tbody tr').find((row) => row.includes('Switch health')) ?? '';
    for (const part of [
      'Switch ports',
      '1.2%',
      '21.4%',
      '+20.2',
      'mostly PoE power',
      'Likely caused an outage',
    ]) {
      expect(signal).toContain(part);
    }
    expect(text('[data-clients] li')).toContain(
      'Authentication failures rose from 4 to 38 (wlan access).',
    );
    expect(text('[data-tests] li').map((line) => line.replace(/\s*·/, ' ·'))).toEqual([
      'A rise of at least 5 points · passed',
      'Devices or WLANs the change did not reach stayed healthy · failed',
      'No other change at the site meanwhile · could not be measured',
    ]);
    const tests = element.querySelector('[data-tests-of]') as HTMLDetailsElement;
    expect(tests.open).toBe(true);
    expect(text('[data-tests-of] summary')).toEqual([
      'Why Switch health reads "Likely caused an outage": 1 of 3 tests passed, 1 not measured',
    ]);
    expect(text('.kv dt')).toEqual(['Paris HQ', 'Lille']);
    expect(text('.kv dd')[1]).toContain('No impact detected');
    expect(text('#others-heading ~ .timeline a')).toEqual(['WLAN updated']);
    // Sites where the same thing happened share one line of the timeline.
    expect(
      text('[data-side] .timeline li > :last-child').some((line) =>
        line.startsWith('Applied at Paris HQ and Lille'),
      ),
    ).toBe(true);
  });

  it('says which signals Mist would not give, instead of leaving them blank', async () => {
    await open(
      impact({
        site_details: [
          site({
            signals: [
              {
                metric: 'application-health',
                effect: 'wan',
                grade: 'not_enough_data',
                before: null,
                after: null,
                classifier: null,
                degraded_since: null,
                error: 'HTTP 400 from the SLE summary',
                tests: [],
              },
            ],
          }),
        ],
        overlapping_change_group_ids: [],
      }),
    );
    expect(text('[data-signal-error]')).toEqual([
      'Could not be read: HTTP 400 from the SLE summary',
    ]);
  });

  it('saves and withdraws the operator answer, then reads the verdict again', async () => {
    await open();
    button('Yes, it did').click();
    const put = http.expectOne(`${BASE}/outages/cg1/feedback`);
    expect(put.request.method).toBe('PUT');
    expect(put.request.body).toEqual({ verdict: 'related' });
    put.flush({});
    await settle();
    http.expectOne(`${BASE}/outages/cg1`).flush(
      impact({
        feedback: { related: 1, not_related: 0, mine: 'related' },
        feedback_entries: [
          {
            user_id: 'u1',
            display_name: 'Alex Martin',
            email: null,
            verdict: 'related',
            grade: 'likely',
            note: null,
            updated_at: '2026-09-07T09:30:00Z',
          },
        ],
      }),
    );
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg1`)
      .flush(detail(summary('cg1', '2026-09-07T09:12:00Z')));
    await settle();
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg7`)
      .flush(detail(summary('cg7', '2026-09-07T09:00:00Z')));
    await settle();
    expect(button('Yes, it did').getAttribute('aria-pressed')).toBe('true');
    expect(text('[data-feedback] li')[0]).toContain('Alex Martin confirmed it');

    button('Withdraw my answer').click();
    const remove = http.expectOne(`${BASE}/outages/cg1/feedback`);
    expect(remove.request.method).toBe('DELETE');
    remove.flush(null, { status: 204, statusText: 'No Content' });
    await settle();
    http.expectOne(`${BASE}/outages/cg1`).flush(impact());
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg1`)
      .flush(detail(summary('cg1', '2026-09-07T09:12:00Z')));
    await settle();
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg7`)
      .flush(detail(summary('cg7', '2026-09-07T09:00:00Z')));
    await settle();
  });

  it('reverts the change through the restore dialog', async () => {
    await open();
    pageAction('Revert this change')!.click();
    expect(opened).toEqual([
      {
        kind: 'restore',
        choices: [
          expect.objectContaining({ logical_object_id: 'obj-1', at: '2026-09-07T09:11:59.999Z' }),
        ],
      },
    ]);
  });

  it('lets viewers read the evidence without answering or reverting', async () => {
    operator = false;
    await open();
    expect(element.querySelector('.btn-primary')).toBeNull();
    expect(
      Array.from(element.querySelectorAll('button')).some((b) =>
        b.textContent?.includes('Yes, it did'),
      ),
    ).toBe(false);
    expect(text('#feedback-heading')).toEqual(['Did this change cause it?']);
  });

  it('says when the detection never evaluated the change', async () => {
    fixture.detectChanges();
    http
      .expectOne(`${BASE}/outages/cg1`)
      .flush({ detail: 'Outage evaluation not found' }, { status: 404, statusText: 'Not Found' });
    http
      .expectOne((r) => r.url === `${BASE}/change-groups/cg1`)
      .flush(detail(summary('cg1', '2026-09-07T09:12:00Z')));
    await settle();
    expect(text('.blank .h3')).toEqual(['The outage detection did not evaluate this change']);
    expect(element.querySelector('a.btn')?.getAttribute('href')).toBe('/changes/cg1');
  });

  it('keeps the tests behind a signal that was not held against the change, collapsed', async () => {
    const site = impact().site_details[0];
    await open(
      impact({
        flagged: null,
        grade: 'unrelated',
        state: null,
        affected_sites: 0,
        reason: 'Devices the change did not reach showed the same drop.',
        site_details: [
          {
            ...site,
            flagged: null,
            flagged_at: null,
            grade: 'unrelated',
            device_evidence: [],
            client_evidence: [],
            signals: [{ ...site.signals[0], grade: 'unrelated' }],
          },
        ],
      }),
    );
    const tests = element.querySelector('[data-tests-of]') as HTMLDetailsElement;
    expect(tests.open).toBe(false);
    expect(text('[data-tests-of] summary')).toEqual([
      'Why Switch health reads "Effect not related": 1 of 3 tests passed, 1 not measured',
    ]);
    expect(text('[data-tests] li')).toHaveLength(3);
  });

  it('does not present an unflagged change as recovered', async () => {
    await open(impact({ flagged: null, grade: 'no_impact', state: null, affected_sites: 0,
      site_details: [], reason: 'No drop detected.' }));
    expect(text('app-pill')[0]).toBe('No impact');
    expect(text('.kpi .v').at(-1)).toBe('–');
  });

  it('explains an open flag with a missing follow-up and shows no invented delta', async () => {
    const signal = { ...site().signals[0], before: 0, after: null, grade: 'not_enough_data' as const };
    await open(impact({
      grade: 'not_enough_data',
      site_details: [site({ grade: 'not_enough_data', signals: [signal] })],
    }));
    expect(text('.notice.warn')[0]).toContain('could not confirm recovery');
    expect(text('tbody td.num.r')).toEqual(['0.0%', '–', '–']);
  });
});
