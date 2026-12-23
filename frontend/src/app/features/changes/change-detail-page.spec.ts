import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { FreezeService, FreezeWindow } from '../../core/freeze.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { OutageDetail } from '../../core/outage.model';
import { TimeContextService } from '../../core/time-context.service';
import { DiffService } from '../history/diff.service';
import { RestoreDialogService } from '../restore/restore-dialog.service';
import { ChangeDetailPage } from './change-detail-page';
import { detail, outage, summary } from './change-fixtures.testing';
import { pageAction, pageTitle } from '../../shared/page-head.testing';

const ORGANIZATION_ID = 'org-1';
const DETAIL_URL = `/api/v1/organizations/${ORGANIZATION_ID}/change-groups/cg1`;
const OUTAGE_URL = `/api/v1/organizations/${ORGANIZATION_ID}/outages/cg1`;

const organizationStub = {
  selected: signal<{ id: string; name: string; status: string } | null>(null),
};

const CHANGE = detail(
  summary('cg1', '2026-09-07T09:12:00Z', 'none', {
    title: 'Network template updated · Campus access',
  }),
  {
    competing_change_group_ids: ['cg5'],
    site_impacts: [
      {
        site_id: 'site-paris',
        site_name: 'Paris HQ',
        devices: [],
        unmonitored_devices: [
          {
            device_mac: 'aa',
            device_name: 'sw-1',
            device_type: 'switch',
            site_mist_id: 'site-paris',
          },
        ],
      },
      { site_id: 'site-lille', site_name: 'Lille', devices: [], unmonitored_devices: [] },
    ],
  },
);

function outageDetail(): OutageDetail {
  return {
    ...outage('cg1'),
    message: null,
    overlapping_change_group_ids: [],
    site_details: [
      {
        site_id: 'site-paris',
        site_name: 'Paris HQ',
        status: 'active',
        checks: 4,
        pushed_at: '2026-09-07T09:12:40Z',
        next_check_at: null,
        last_error: null,
        grade: 'likely',
        flagged: 'likely',
        flagged_at: '2026-09-07T09:15:00Z',
        recovered_at: null,
        onset: '2026-09-07T09:13:00Z',
        reason: 'AP disconnected on 3 devices after the push.',
        overlapping: false,
        devices: Array.from({ length: 5 }, (_, i) => ({
          device_type: 'switch',
          device_mac: `aa0${i}`,
        })),
        scope: [],
        signals: [],
        device_evidence: [],
        client_evidence: [],
        expected: [],
      },
    ],
    feedback_entries: [],
  };
}

const freezeStub = { covering: signal<FreezeWindow[]>([]) };

describe('ChangeDetailPage', () => {
  let fixture: ComponentFixture<ChangeDetailPage>;
  let httpMock: HttpTestingController;
  let time: TimeContextService;
  let element: HTMLElement;

  beforeEach(async () => {
    localStorage.clear();
    freezeStub.covering.set([]);
    organizationStub.selected.set({
      id: ORGANIZATION_ID,
      name: 'Northwind Retail',
      status: 'verified',
    });
    await TestBed.configureTestingModule({
      imports: [ChangeDetailPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: OrganizationContextService,
          useValue: organizationStub as unknown as OrganizationContextService,
        },
        { provide: AuthService, useValue: { can: () => true, user: signal(null) } },
        { provide: FreezeService, useValue: freezeStub as unknown as FreezeService },
        {
          provide: DiffService,
          useValue: {
            raw: vi.fn().mockResolvedValue({
              before: { name: 'Campus access', vlan_id: 20 },
              after: { name: 'Campus access', vlan_id: 30 },
              line_count: 4,
              from_version: null,
              to_version: null,
            }),
          },
        },
      ],
    }).compileComponents();
    httpMock = TestBed.inject(HttpTestingController);
    time = TestBed.inject(TimeContextService);
    time.returnToNow();
    fixture = TestBed.createComponent(ChangeDetailPage);
    fixture.componentRef.setInput('id', 'cg1');
    element = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => {
    time.returnToNow();
    // The diff card asks whether AI can explain it; the page itself never waits for the answer.
    for (const request of httpMock.match('/api/v1/ai/status')) {
      request.flush({ enabled: false, automatic_summaries: false });
    }
    httpMock.verify();
  });

  function text(selector: string): string[] {
    return Array.from(element.querySelectorAll(selector)).map((node) =>
      (node.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => setTimeout(resolve));
      await fixture.whenStable();
      fixture.detectChanges();
    }
  }

  it('says when the change was made during a freeze', async () => {
    freezeStub.covering.set([
      {
        id: 'f1',
        name: 'Quarter close',
        note: '',
        starts_at: '2026-09-07T08:00:00Z',
        ends_at: '2026-09-08T08:00:00Z',
        organization_ids: [],
        phase: 'ended',
        changes: 1,
        created_at: '2026-09-01T08:00:00Z',
        updated_at: '2026-09-01T08:00:00Z',
      },
    ]);
    fixture.detectChanges();
    httpMock.expectOne(DETAIL_URL).flush(CHANGE);
    httpMock.expectOne(OUTAGE_URL).flush(outageDetail());
    await settle();
    httpMock
      .expectOne(`/api/v1/organizations/${ORGANIZATION_ID}/change-groups/cg5`)
      .flush(summary('cg5', '2026-09-07T08:00:00Z', 'none', { title: 'WLAN updated · Guest' }));
    await settle();

    expect(text('.kv dt')).toContain('Freeze');
    expect(text('.kv dd')).toContain('Made during Quarter close');
  });

  it('shows what changed, where it applies and the impact the detection found', async () => {
    fixture.detectChanges();
    httpMock.expectOne(DETAIL_URL).flush(CHANGE);
    httpMock.expectOne(OUTAGE_URL).flush(outageDetail());
    await settle();
    httpMock
      .expectOne(`/api/v1/organizations/${ORGANIZATION_ID}/change-groups/cg5`)
      .flush(summary('cg5', '2026-09-07T08:00:00Z', 'none', { title: 'WLAN updated · Guest' }));
    await settle();

    expect([pageTitle()]).toEqual(['Network template updated · Campus access']);
    expect(text('[data-kind=removed] del')).toEqual(['Removed: "vlan_id": 20']);
    expect(text('[data-kind=added] ins')).toEqual(['Added: "vlan_id": 30']);
    expect(
      text('app-pill').some((label) => label === 'Likely impact · ongoing'),
    ).toBe(true);
    expect(element.textContent).toContain('AP disconnected on 3 devices after the push.');
    expect(text('tbody th[scope=row]')).toEqual(['Paris HQ', 'Lille']);
    expect(text('tbody tr td:last-child')[0]).toContain('Likely impact · ongoing');
    expect(text('tbody tr td:last-child')[1]).toBe('Not monitored');
    expect(text('.timeline a')).toEqual(['WLAN updated · Guest']);
    expect(element.querySelector('.timeline a')?.getAttribute('href')).toBe('/changes/cg5');
  });

  it('gives the detection\'s own reason for a change it did not flag, and links to what it measured', async () => {
    fixture.detectChanges();
    httpMock.expectOne(DETAIL_URL).flush(CHANGE);
    httpMock.expectOne(OUTAGE_URL).flush(
      {
        ...outageDetail(),
        flagged: null,
        state: null,
        grade: 'not_monitored',
        affected_sites: 0,
        reason: 'Not monitored: nothing this change set is watched.',
        site_details: [],
      } satisfies OutageDetail,
    );
    await settle();
    httpMock.match(() => true).forEach((request) => request.flush(null));
    await settle();

    const panel = element.querySelector('section[aria-labelledby="impact-heading"]') as HTMLElement;
    expect(panel.textContent).toContain('Not monitored: nothing this change set is watched.');
    expect(panel.querySelector('[data-verdict-link]')?.getAttribute('href')).toBe('/impact/cg1');
    // The older monitoring's measurements are not shown beside the detection's verdict.
    expect(element.querySelector('[data-evidence]')).toBeNull();
  });

  it('says so when the detection did not answer', async () => {
    fixture.detectChanges();
    httpMock.expectOne(DETAIL_URL).flush(CHANGE);
    httpMock.expectOne(OUTAGE_URL).flush(null, { status: 503, statusText: 'Unavailable' });
    await settle();
    httpMock.match(() => true).forEach((request) => request.flush(null));
    await settle();

    expect(element.querySelector('[data-outage-failed]')?.textContent).toContain(
      'The outage detection did not answer',
    );
  });

  it('reverts each object the change touched to just before the change', async () => {
    fixture.detectChanges();
    httpMock.expectOne(DETAIL_URL).flush(CHANGE);
    httpMock.expectOne(OUTAGE_URL).flush(outageDetail());
    await settle();
    httpMock
      .expectOne(`/api/v1/organizations/${ORGANIZATION_ID}/change-groups/cg5`)
      .flush(summary('cg5', '2026-09-07T08:00:00Z', 'none'));
    await settle();

    pageAction('Revert this change')!.click();
    const request = TestBed.inject(RestoreDialogService).request();
    expect(request?.kind).toBe('restore');
    const choice = request?.kind === 'restore' ? request.choices[0] : null;
    expect(choice?.logical_object_id).toBe('obj-1');
    expect(choice?.at).toBe('2026-09-07T09:11:59.999Z');
    expect(choice?.unavailable).toBeUndefined();
  });

  it('says plainly when the change does not exist', async () => {
    fixture.detectChanges();
    httpMock
      .expectOne(DETAIL_URL)
      .flush({ detail: 'Change group not found' }, { status: 404, statusText: 'Not Found' });
    httpMock
      .expectOne(OUTAGE_URL)
      .flush({ detail: 'Outage evaluation not found' }, { status: 404, statusText: 'Not Found' });
    await settle();
    expect(text('.blank .h3')).toEqual(['This change was not found']);
  });

  it('withholds impact at a past instant and asks the detection nothing', async () => {
    time.setAsOf(new Date('2026-09-08T00:00:00Z'));
    fixture.detectChanges();
    httpMock
      .expectOne(
        (r) => r.url === DETAIL_URL && r.params.get('as_of') === '2026-09-08T00:00:00.000Z',
      )
      .flush({ ...CHANGE, impact_known: false, site_impacts: [], competing_change_group_ids: [] });
    httpMock.expectNone(OUTAGE_URL);
    await settle();
    expect(element.textContent).toContain('Impact is not shown for a past instant.');
  });
});
