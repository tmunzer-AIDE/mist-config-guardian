import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { OrganizationOverview } from '../../core/overview.service';
import { TimeContextService } from '../../core/time-context.service';
import { outage, summary } from '../changes/change-fixtures.testing';
import { OverviewPage } from './overview-page';

const ORGANIZATION_ID = 'org-1';
const OVERVIEW_URL = `/api/v1/organizations/${ORGANIZATION_ID}/overview`;
const OUTAGES_URL = `/api/v1/organizations/${ORGANIZATION_ID}/outages`;

let canOperate = true;

const organizationStub = {
  selected: signal<{ id: string; name: string; status: string } | null>(null),
  isEmpty: signal(false),
};

function overview(overrides: Partial<OrganizationOverview> = {}): OrganizationOverview {
  return {
    generated_at: '2026-09-08T09:00:00Z',
    range_start: '2026-09-07T09:00:00Z',
    range_end: '2026-09-08T09:00:00Z',
    counts: {
      change_groups: 3,
      impacting: 0,
      mine: 1,
      unrecovered: 0,
      pending_approvals: 1,
      failed_restores: 0,
    },
    change_groups: [
      summary('cg1', '2026-09-08T08:12:00Z', 'none', {
        title: 'Network template updated · Campus access',
      }),
      summary('cg2', '2026-09-08T07:00:00Z', 'critical', { title: 'WLAN updated · Corp' }),
    ],
    safety_net: [
      { key: 'backup', label: 'Last backup succeeded', status: 'ok', detail: '03:00Z' },
      { key: 'webhook', label: 'Webhook not configured', status: 'warn', detail: '—' },
    ],
    pending_approvals: [
      {
        id: 'ap-1',
        restore_operation_id: 'op-1',
        title: 'Restore of WLAN Corp to version 6',
        detail: 'It deletes one object.',
        requested_by_email: 'sam@example.com',
        requested_at: '2026-09-08T08:40:00Z',
      },
    ],
    failed_restores: [],
    latest_snapshot_at: '2026-09-08T03:00:00Z',
    latest_snapshot_objects: 1204,
    ...overrides,
  };
}

describe('OverviewPage', () => {
  let fixture: ComponentFixture<OverviewPage>;
  let httpMock: HttpTestingController;
  let time: TimeContextService;
  let element: HTMLElement;

  beforeEach(async () => {
    localStorage.clear();
    canOperate = true;
    organizationStub.selected.set({
      id: ORGANIZATION_ID,
      name: 'Northwind Retail',
      status: 'verified',
    });
    organizationStub.isEmpty.set(false);
    await TestBed.configureTestingModule({
      imports: [OverviewPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: OrganizationContextService,
          useValue: organizationStub as unknown as OrganizationContextService,
        },
        { provide: AuthService, useValue: { can: () => canOperate, user: signal(null) } },
      ],
    }).compileComponents();
    httpMock = TestBed.inject(HttpTestingController);
    time = TestBed.inject(TimeContextService);
    time.returnToNow();
    fixture = TestBed.createComponent(OverviewPage);
    element = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => {
    time.returnToNow();
    httpMock.verify();
  });

  function text(selector: string): string[] {
    return Array.from(element.querySelectorAll(selector)).map((node) =>
      (node.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  async function settle(): Promise<void> {
    await fixture.whenStable();
    fixture.detectChanges();
  }

  it('lists what needs attention now: ongoing impact, approvals and backup problems', async () => {
    fixture.detectChanges();
    httpMock.expectOne((r) => r.url === OVERVIEW_URL && !r.params.has('as_of')).flush(overview());
    httpMock
      .expectOne((r) => r.url === OUTAGES_URL && r.params.get('grade') === 'attention')
      .flush({ items: [outage('cg1'), outage('cg9', { state: 'recovered' })], total: 2 });
    await settle();

    const attention = text('.attention-list .row-title');
    expect(attention).toEqual([
      'AP disconnected on 3 devices after the push.',
      'Restore of WLAN Corp to version 6',
      'Webhook not configured',
    ]);
    expect(text('.attention-list .pill')[0]).toContain('Impact · ongoing');
    // The suspected change is named by its own title from the feed.
    expect(text('.attention-list .sub')[0]).toContain('Network template updated · Campus access');
    // A red item makes the card urgent.
    expect(element.querySelector('.attention-card')?.classList).toContain('attention');
  });

  it('counts impact from the outage detection and marks the latest changes with it', async () => {
    fixture.detectChanges();
    httpMock.expectOne(OVERVIEW_URL + '?range=24h').flush(overview());
    httpMock
      .expectOne((r) => r.url === OUTAGES_URL)
      .flush({ items: [outage('cg1'), outage('cg9', { state: 'recovered' })], total: 2 });
    await settle();

    const impact = element.querySelector('.metric') as HTMLElement;
    expect(impact.textContent).toContain('Impact');
    expect(impact.textContent).toContain('2');
    expect(impact.textContent).toContain('1 ongoing · 1 recovered');
    expect(text('.tbl tbody tr .row-title')).toEqual([
      'Network template updated · Campus access',
      'WLAN updated · Corp',
    ]);
    expect(element.querySelector('.tbl tbody tr a.row-title')?.getAttribute('href')).toBe(
      '/changes/cg1',
    );
    expect(text('.tbl tbody tr td:last-child')).toEqual([
      'Impact · ongoing',
      'Critical impact · −29',
    ]);
    expect(text('.facts dt')).toEqual(['Backup', 'Capture', 'Last full snapshot']);
  });

  it('says impact is unavailable rather than none when the detection does not answer', async () => {
    fixture.detectChanges();
    httpMock.expectOne((r) => r.url === OVERVIEW_URL).flush(overview());
    httpMock
      .expectOne((r) => r.url === OUTAGES_URL)
      .flush('', { status: 500, statusText: 'Server Error' });
    await settle();
    expect((element.querySelector('.metric') as HTMLElement).textContent).toContain(
      'Outage detection unavailable',
    );
  });

  it('asks the server for the past and shows nothing that only has a present', async () => {
    const instant = new Date('2026-09-01T12:00:00Z');
    time.setAsOf(instant);
    fixture.detectChanges();
    httpMock
      .expectOne((r) => r.url === OVERVIEW_URL && r.params.get('as_of') === instant.toISOString())
      .flush(overview({ historical: true, pending_approvals: [], safety_net: [] }));
    httpMock.expectNone((r) => r.url === OUTAGES_URL);
    await settle();

    expect(element.querySelector('.attention-card')).toBeNull();
    expect(element.textContent).toContain('not shown for a past instant');
    expect(element.querySelector('#health-heading')?.parentElement?.textContent).toContain(
      'not shown for a past instant',
    );
  });

  it('asks for onboarding rather than describing an organization that does not exist', async () => {
    organizationStub.selected.set(null);
    organizationStub.isEmpty.set(true);
    fixture.detectChanges();
    await settle();
    expect(text('.empty-state h2')).toEqual(['No organization onboarded yet']);
    expect(element.textContent).toContain('Open organization setup');
  });

  it('shows a viewer the waiting restores without a button the route would refuse', async () => {
    canOperate = false;
    fixture.detectChanges();
    httpMock.expectOne((r) => r.url === OVERVIEW_URL && !r.params.has('as_of')).flush(
      overview({
        failed_restores: [
          {
            id: 'op-9',
            title: 'Non-destructive restore',
            detail: '1 planned action',
            failed_at: '2026-09-08T08:00:00Z',
            compensation_available: false,
          },
        ],
      }),
    );
    httpMock.expectOne((r) => r.url === OUTAGES_URL).flush({ items: [], total: 0 });
    await settle();

    const restoreLinks = Array.from(element.querySelectorAll('a')).filter((a) =>
      (a.getAttribute('href') ?? '').startsWith('/restores'),
    );
    expect(restoreLinks).toEqual([]);
    const list = text('.attention-list li').join(' ');
    expect(list).toContain('Non-destructive restore');
    expect(list).toContain('An operator or administrator can review it.');
  });
});
