import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { FreezeService, FreezeWindow } from '../../core/freeze.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { TimeContextService } from '../../core/time-context.service';
import { outage, summary } from './change-fixtures.testing';
import { ChangesPage } from './changes-page';

const ORGANIZATION_ID = 'org-1';
const INDEX_URL = `/api/v1/organizations/${ORGANIZATION_ID}/change-groups`;
const OUTAGES_URL = `/api/v1/organizations/${ORGANIZATION_ID}/outages`;

const organizationStub = {
  selected: signal<{ id: string; name: string; status: string } | null>(null),
};

const freezeStub = {
  covering: signal<FreezeWindow[]>([]),
  active: signal<FreezeWindow | null>(null),
};
const FREEZE: FreezeWindow = {
  id: 'f1',
  name: 'Quarter close',
  note: 'Finance closes the books',
  starts_at: '2026-09-07T08:00:00Z',
  ends_at: '2026-09-08T08:00:00Z',
  organization_ids: [],
  phase: 'active',
  changes: 1,
  created_at: '2026-09-01T08:00:00Z',
  updated_at: '2026-09-01T08:00:00Z',
};

const MONDAY = summary('cg1', '2026-09-07T09:12:00Z', 'none', {
  title: 'Network template updated · Campus access',
});
const MONDAY_EARLY = summary('cg2', '2026-09-07T05:41:00Z', 'warning', {
  impact_label: 'WARNING −12',
});
const SUNDAY = summary('cg3', '2026-09-06T22:03:00Z', 'none', { devices_label: 'org-wide' });

describe('ChangesPage', () => {
  let fixture: ComponentFixture<ChangesPage>;
  let httpMock: HttpTestingController;
  let time: TimeContextService;
  let element: HTMLElement;

  beforeEach(async () => {
    localStorage.clear();
    freezeStub.covering.set([]);
    freezeStub.active.set(null);
    organizationStub.selected.set({
      id: ORGANIZATION_ID,
      name: 'Northwind Retail',
      status: 'verified',
    });
    await TestBed.configureTestingModule({
      imports: [ChangesPage],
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
      ],
    }).compileComponents();
    httpMock = TestBed.inject(HttpTestingController);
    time = TestBed.inject(TimeContextService);
    time.returnToNow();
    fixture = TestBed.createComponent(ChangesPage);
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
    // Twice: the shell's loading flag drops a turn after the list answers.
    for (let round = 0; round < 2; round += 1) {
      await fixture.whenStable();
      fixture.detectChanges();
    }
  }

  const flaggedRead = (r: { url: string; params: { get(name: string): string | null } }) =>
    r.url === OUTAGES_URL && r.params.get('grade') === 'attention';
  const evaluatedRead = (r: { url: string; params: { get(name: string): string | null } }) =>
    r.url === OUTAGES_URL && r.params.get('grade') === 'all';

  /** `evaluated`: the changes the detection graded without flagging them. */
  function answer(
    items = [MONDAY, MONDAY_EARLY, SUNDAY],
    outages = [outage('cg1')],
    evaluated: ReturnType<typeof outage>[] = [],
  ): void {
    httpMock.expectOne((r) => r.url === INDEX_URL).flush({ items, total: items.length });
    httpMock.expectOne(flaggedRead).flush({ items: outages, total: outages.length });
    httpMock
      .expectOne(evaluatedRead)
      .flush({ items: [...outages, ...evaluated], total: outages.length + evaluated.length });
  }

  it('reads the first page over the window and groups rows under their day', async () => {
    fixture.detectChanges();
    const request = httpMock.expectOne((r) => r.url === INDEX_URL);
    expect(request.request.params.get('range')).toBe('24h');
    expect(request.request.params.get('severity')).toBe('any');
    expect(request.request.params.get('limit')).toBe('100');
    expect(request.request.params.get('skip')).toBe('0');
    request.flush({ items: [MONDAY, MONDAY_EARLY, SUNDAY], total: 3 });
    httpMock
      .expectOne((r) => r.url === OUTAGES_URL && r.params.get('grade') === 'attention')
      .flush({ items: [], total: 0 });
    httpMock.expectOne(evaluatedRead).flush({ items: [], total: 0 });
    await settle();

    expect(text('th[scope=rowgroup]')).toEqual(['Monday 7 September', 'Sunday 6 September']);
    expect(text('tbody tr[data-change-id] td:nth-child(2) a')).toEqual([
      'Network template updated · Campus access',
      'Change cg2',
      'Change cg3',
    ]);
    expect(element.querySelector('tbody tr[data-change-id] td:nth-child(2) a')?.getAttribute('href')).toBe('/changes/cg1');
    expect(text('tbody tr[data-change-id] td:nth-child(3)')).toContain('Organization-wide');
  });

  it('says a freeze is in effect and marks the changes made during it', async () => {
    freezeStub.covering.set([FREEZE]);
    freezeStub.active.set(FREEZE);
    fixture.detectChanges();
    answer([MONDAY, MONDAY_EARLY, SUNDAY], []);
    await settle();

    const banner = element.querySelector('.banner.warn') as HTMLElement;
    expect(banner.textContent).toContain('Quarter close is in effect');
    expect(banner.textContent).toContain('1 change has been made during it.');
    expect(banner.textContent).toContain('Finance closes the books');
    // Only the 09:12 change falls inside the freeze, which began at 08:00.
    expect(
      Array.from(element.querySelectorAll('tbody tr[data-change-id]')).map(
        (row) => row.querySelector('[data-freeze]') !== null,
      ),
    ).toEqual([true, false, false]);
    expect(element.querySelector('[data-freeze]')?.getAttribute('title')).toBe(
      'Made during Quarter close',
    );
  });

  it('shows no freeze when none covers the organization', async () => {
    fixture.detectChanges();
    answer([MONDAY], []);
    await settle();
    expect(element.querySelector('.banner.warn')).toBeNull();
    expect(element.querySelector('[data-freeze]')).toBeNull();
  });

  it('marks a change the outage detection flagged and puts an ongoing one on top', async () => {
    fixture.detectChanges();
    answer();
    await settle();

    expect(text('tbody tr[data-change-id] td:last-child')).toEqual([
      'Likely impact · ongoing',
      'Warning · −12',
      'No impact detected',
    ]);
    // The verdict leads to what was measured; a change never evaluated has nowhere to lead.
    expect(
      [...element.querySelectorAll('tbody tr[data-change-id] td:last-child')].map(
        (cell) => cell.querySelector('a')?.getAttribute('href') ?? null,
      ),
    ).toEqual(['/impact/cg1', null, null]);
    const banner = element.querySelector('.need.bad') as HTMLElement;
    expect(banner.textContent).toContain('AP disconnected on 3 devices after the push.');
    expect(banner.textContent).toContain(
      'Suspected change: Network template updated · Campus access',
    );
    expect([...banner.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toEqual([
      '/impact/cg1',
      '/changes/cg1',
      '/impact/cg1',
    ]);
  });

  it('words a cleared or dismissed change as the detection does, and keeps red for an open flag', async () => {
    fixture.detectChanges();
    const dismissed = outage('cg1', { feedback: { related: 0, not_related: 2, mine: null } });
    answer(
      [MONDAY, MONDAY_EARLY, SUNDAY],
      [dismissed],
      [
        outage('cg2', {
          flagged: null,
          state: null,
          grade: 'not_monitored',
          reason: 'Not monitored: no site in its scope.',
        }),
      ],
    );
    await settle();

    expect(text('tbody tr[data-change-id] td:last-child')).toEqual([
      'Dismissed · not related',
      'Not monitored',
      'No impact detected',
    ]);
    expect(element.querySelector('.need.bad')).toBeNull();
    expect(element.querySelector('tbody .pill.bad')).toBeNull();
    const cleared = element.querySelector('[data-change-id="cg2"] [data-impact]') as HTMLElement;
    expect(cleared.getAttribute('title')).toBe('Not monitored: no site in its scope.');
    expect(cleared.querySelector('a')?.getAttribute('href')).toBe('/impact/cg2');
  });

  it('shows only the changes with impact when asked, without reading the full list', async () => {
    fixture.componentRef.setInput('show', 'impact');
    fixture.detectChanges();
    httpMock.expectNone((r) => r.url === INDEX_URL);
    httpMock
      .expectOne((r) => r.url === OUTAGES_URL)
      .flush({
        items: [
          outage('cg1'),
          outage('cg7', {
            state: 'recovered',
            objects: [{ object_type: 'wlans', object_name: 'Corp' }],
          }),
        ],
        total: 2,
      });
    await settle();

    expect(text('h2#changes-heading')).toEqual(['Changes with impact']);
    expect(text('tbody tr[data-change-id] td:nth-child(2) a')).toEqual(['Network template · Campus access', 'WLAN · Corp']);
    expect(text('tbody tr[data-change-id] td:last-child')).toEqual([
      'Likely impact · ongoing',
      'Likely impact · recovered',
    ]);
    expect(element.querySelector('.seg button[aria-pressed="true"]')?.textContent?.trim()).toBe(
      'With impact',
    );
  });

  it('narrows the read to the admin named by ?actor= and offers a way out', async () => {
    fixture.componentRef.setInput('actor', 'j.mercer');
    fixture.detectChanges();
    expect(httpMock.expectOne((r) => r.url === INDEX_URL).request.params.get('actor')).toBe(
      'j.mercer',
    );
    httpMock.expectOne(flaggedRead).flush({ items: [], total: 0 });
    httpMock.expectOne(evaluatedRead).flush({ items: [], total: 0 });
    await settle();
    expect(text('#actor-filter')).toEqual(['By j.mercer']);

    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    (element.querySelector('#clear-actor') as HTMLButtonElement).click();
    expect(navigate).toHaveBeenCalledWith(
      [],
      expect.objectContaining({ queryParams: { actor: null } }),
    );
  });

  it('searches on the server from the first page', async () => {
    fixture.detectChanges();
    answer();
    await settle();
    const input = element.querySelector('input[type=search]') as HTMLInputElement;
    input.value = '  campus ';
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    fixture.detectChanges();
    const request = httpMock.expectOne((r) => r.url === INDEX_URL);
    expect(request.request.params.get('q')).toBe('campus');
    expect(request.request.params.get('skip')).toBe('0');
    request.flush({ items: [], total: 0 });
    await settle();
    expect(text('.blank .h3')).toEqual(['No matching changes']);
  });

  it('sends a link from before the change detail had its own page to that page', async () => {
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    fixture.componentRef.setInput('group', 'cg1');
    fixture.detectChanges();
    await fixture.whenStable();
    expect(navigate).toHaveBeenCalledWith(
      ['/changes', 'cg1'],
      expect.objectContaining({ replaceUrl: true }),
    );
    httpMock.expectNone((r) => r.url === INDEX_URL);
    httpMock.match((r) => r.url === OUTAGES_URL);
  });

  it('offers only the full list at a past instant and reads no impact', async () => {
    time.setAsOf(new Date('2026-09-01T12:00:00Z'));
    fixture.detectChanges();
    expect(httpMock.expectOne((r) => r.url === INDEX_URL).request.params.get('as_of')).toBe(
      '2026-09-01T12:00:00.000Z',
    );
    httpMock.expectNone((r) => r.url === OUTAGES_URL);
    await settle();
    expect(element.querySelector('.seg')).toBeNull();
  });

  it('explains an organization with no snapshot yet', async () => {
    organizationStub.selected.set({
      id: ORGANIZATION_ID,
      name: 'Northwind Retail',
      status: 'pending',
    });
    fixture.detectChanges();
    answer([], []);
    await settle();
    expect(text('.blank .h3')).toEqual(['No snapshot yet for Northwind Retail']);
  });
});
