import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { TimeContextService } from '../../core/time-context.service';
import { outage, summary } from '../changes/change-fixtures.testing';
import { ImpactListPage } from './impact-list-page';
import { pageSub } from '../../shared/page-head.testing';

const LIST = '/api/v1/organizations/org-1/outages';
const CHANGES = '/api/v1/organizations/org-1/change-groups';

describe('ImpactListPage', () => {
  let fixture: ComponentFixture<ImpactListPage>;
  let http: HttpTestingController;
  let element: HTMLElement;
  let time: TimeContextService;

  beforeEach(async () => {
    localStorage.clear();
    await TestBed.configureTestingModule({
      imports: [ImpactListPage],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: OrganizationContextService, useValue: { selected: signal({ id: 'org-1' }) } },
        { provide: AuthService, useValue: { can: () => true, user: signal(null) } },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
    time = TestBed.inject(TimeContextService);
    fixture = TestBed.createComponent(ImpactListPage);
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

  const items = [
    outage('cg1'),
    outage('cg2', {
      state: 'recovered',
      flagged: 'possibly',
      since: '2026-09-07T10:00:00Z',
      objects: [{ object_type: 'wlans', object_name: 'Guest' }],
    }),
    outage('cg3', {
      state: 'recovered',
      feedback: { related: 0, not_related: 2, mine: null },
      objects: [{ object_type: 'gatewaytemplates', object_name: 'Branch WAN' }],
    }),
  ];

  it('lists each flagged change with its state, sites and confidence', async () => {
    fixture.detectChanges();
    expect(element.querySelectorAll('[data-slot=skeleton]').length).toBeGreaterThan(0);
    const request = http.expectOne((r) => r.url === LIST);
    expect(request.request.params.get('grade')).toBe('all');
    expect(request.request.params.get('range')).toBe(time.range());
    request.flush({
      items,
      total: 3,
      feedback: { likely: { related: 3, not_related: 1 } },
    });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();

    expect(text('tbody td:first-child')).toEqual([
      'Likely impact · ongoing',
      'Possible impact · recovered',
      'Dismissed · not related',
    ]);
    expect(text('tbody td:nth-child(2) a')).toEqual([
      'Network template · Campus access',
      'WLAN · Guest',
      'Gateway template · Branch WAN',
    ]);
    expect(element.querySelector('tbody td:nth-child(2) a')?.getAttribute('href')).toBe(
      '/impact/cg1',
    );
    expect(text('tbody tr:first-child td:nth-child(3)')).toEqual(['1 of 4 sites']);
    expect(text('tbody td:last-child')).toEqual(['High', 'Medium', 'High']);
    expect(text('.seg button')).toEqual([
      'Ongoing 1',
      'Unresolved 0',
      'Recovered 1',
      'Not related 1',
      'All 3',
    ]);
    expect(element.textContent).toContain(
      'high confidence flags were confirmed 3 times and called unrelated 1 time',
    );
    expect(element.textContent).toContain('2 said not related');
  });

  it('keeps final checks with missing evidence out of recovered changes', async () => {
    fixture.componentRef.setInput('status', 'unresolved');
    fixture.detectChanges();
    const unresolved = { ...items[0], state: 'unresolved', status: 'final', grade: 'not_enough_data' };
    http.expectOne((r) => r.url === LIST).flush({ items: [unresolved, items[1]], total: 2 });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();
    expect(text('tbody td:first-child')).toEqual(['Likely impact · unresolved']);
    expect(element.textContent).toContain('Recovery unconfirmed');
  });

  it('filters by the status in the address and writes a new one there', async () => {
    fixture.componentRef.setInput('status', 'recovered');
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({ items, total: 3 });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();
    expect(text('tbody td:nth-child(2) a')).toEqual(['WLAN · Guest']);

    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    (element.querySelectorAll('.seg button')[4] as HTMLButtonElement).click();
    expect(navigate).toHaveBeenCalledWith(['/impact'], {
      queryParams: { status: null },
      replaceUrl: true,
    });
  });

  it('says so when nothing was flagged, and offers a retry when the list fails', async () => {
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({ items: [], total: 0 });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();
    expect(text('.blank .h3')[0]).toMatch(/^No change in the last/);

    time.setRange('30d');
    await settle();
    http
      .expectOne((r) => r.url === LIST && r.params.get('range') === '30d')
      .flush({ detail: 'down' }, { status: 503, statusText: 'Unavailable' });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();
    expect(text('[role=alert]')[0]).toContain('could not be loaded');
    (element.querySelector('[role=alert] button') as HTMLButtonElement).click();
    await settle();
    http.expectOne((r) => r.url === LIST).flush({ items, total: 3 });
    http.expectOne((r) => r.url === CHANGES).flush({ items: [], total: 0 });
    await settle();
    expect(element.querySelectorAll('tbody tr').length).toBe(3);
  });

  it('lists every change under All, with the outcome of those nothing was flagged for', async () => {
    fixture.detectChanges();
    http
      .expectOne((r) => r.url === LIST)
      .flush({
        items: [
          outage('cg1', { occurred_at: '2026-09-07T09:00:00Z' }),
          outage('cg2', {
            occurred_at: '2026-09-06T09:00:00Z',
            grade: 'no_impact',
            flagged: null,
            state: null,
            sites: 2,
          }),
        ],
        total: 2,
      });
    http
      .expectOne((r) => r.url === CHANGES)
      .flush({
        items: [
          summary('cg1', '2026-09-07T09:00:00Z'),
          summary('cg2', '2026-09-06T09:00:00Z'),
          summary('cg3', '2026-09-05T09:00:00Z'),
        ],
        total: 3,
      });
    await settle();
    expect(text('tbody td:first-child')).toEqual([
      'Likely impact · ongoing',
      'No impact',
      'Not monitored',
    ]);
    expect(text('tbody .sub')).toContain(
      'No drop in service at the 2 sites it reached.',
    );
    expect(text('tbody .sub')).toContain('Not monitored: no site in its scope.');
    const links = Array.from(element.querySelectorAll('tbody td:nth-child(2) a'));
    expect(links.map((a) => a.getAttribute('href'))).toEqual([
      '/impact/cg1',
      '/impact/cg2',
      '/changes/cg3',
    ]);
    expect(text('.seg button')).toEqual([
      'Ongoing 1',
      'Unresolved 0',
      'Recovered 0',
      'Not related 0',
      'All 3',
    ]);
    expect(pageSub()).toBe('1 flagged change of 3 changes in the last 24 hours');
  });

  it('shows nothing for a past instant', async () => {
    time.setAsOf(new Date('2026-09-01T00:00:00Z'));
    fixture.detectChanges();
    await settle();
    http.expectNone((r) => r.url === LIST);
    expect(text('.blank .h3')).toEqual(['Impact is not shown for a past instant']);
  });

  it('keeps unmatched changes unknown until their evaluation page arrives', async () => {
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({ items: [items[0]], total: 2 });
    http.expectOne((r) => r.url === CHANGES).flush({
      items: [summary('cg2', '2026-09-01T10:00:00Z')], total: 1,
    });
    await settle();
    expect(text('[data-change-id="cg2"] td:first-child')).toEqual(['Unknown']);
    expect(text('.notice')[0]).toContain('1 of 2 evaluations loaded');
    element.querySelector<HTMLButtonElement>('.notice button')!.click();
    http.expectOne((r) => r.url === LIST && r.params.get('skip') === '1')
      .flush({ items: [items[1]], total: 2 });
    await settle();
    expect(text('[data-change-id="cg2"] td:first-child')).toEqual(['Possible impact · recovered']);
    expect(text('.notice')).toEqual([]);
    expect(text('tbody tr')).toHaveLength(2);
  });

  it('distinguishes partial history from a quiet window and preserves verdict reasons', async () => {
    fixture.detectChanges();
    http.expectOne((r) => r.url === LIST).flush({
      items: [outage('cg1', {
        flagged: null, state: null, grade: 'unrelated', reason: 'Peers showed the same drop.',
      })],
      total: 1,
    });
    http.expectOne((r) => r.url === CHANGES).flush({}, { status: 503, statusText: 'Unavailable' });
    await settle();
    expect(text('[role=alert]')[0]).toContain('Only evaluated changes');
    expect(text('tbody td:first-child')).toEqual(['Effect not related']);
    expect(text('tbody .sub')).toContain('Peers showed the same drop.');
  });
});
