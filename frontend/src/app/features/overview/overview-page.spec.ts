import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { ChangeGroupSummary } from '../../core/change-group.model';
import { OutageSummary } from '../../core/outage.model';
import { OrganizationOverview, OverviewService } from '../../core/overview.service';
import { TimeContextService } from '../../core/time-context.service';
import { outage, summary } from '../changes/change-fixtures.testing';
import { OverviewPage } from './overview-page';

const ORGANIZATION_ID = 'org-1';
const OVERVIEW_URL = `/api/v1/organizations/${ORGANIZATION_ID}/overview`;
const OUTAGES_URL = `/api/v1/organizations/${ORGANIZATION_ID}/outages`;
const CHANGES_URL = `/api/v1/organizations/${ORGANIZATION_ID}/change-groups`;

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
      previous_change_groups: 1,
      impacting: 0,
      mine: 1,
      unrecovered: 0,
      pending_approvals: 1,
      failed_restores: 0,
    },
    change_groups: [
      summary('cg1', '2026-09-08T08:12:00Z', 'none', {
        title: 'Network template updated · Campus access',
        object_types: ['networktemplates'],
      }),
      summary('cg2', '2026-09-08T07:00:00Z', 'critical', {
        title: 'WLAN updated · Corp',
        object_types: ['wlans'],
      }),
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

  const signedIn = signal<{ id: string } | null>(null);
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
        { provide: AuthService, useValue: { can: () => canOperate, user: signedIn } },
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

  /** The three reads the page makes, answered. */
  function answer(
    options: {
      model?: OrganizationOverview;
      changes?: ChangeGroupSummary[];
      outages?: OutageSummary[] | 'fail';
      evaluationTotal?: number;
    } = {},
  ): void {
    const model = options.model ?? overview();
    httpMock.expectOne((r) => r.url === OVERVIEW_URL).flush(model);
    httpMock
      .expectOne((r) => r.url === CHANGES_URL && r.params.get('limit') === '500')
      .flush({
        items: options.changes ?? model.change_groups,
        total: (options.changes ?? model.change_groups).length,
      });
    if (model.historical) return;
    const outages = httpMock.expectOne(
      (r) => r.url === OUTAGES_URL && r.params.get('grade') === 'all',
    );
    if (options.outages === 'fail') {
      outages.flush('', { status: 500, statusText: 'Server Error' });
    } else {
      const items = options.outages ?? [
        outage('cg1'),
        outage('cg2', { flagged: null, grade: 'no_impact', state: null }),
      ];
      outages.flush({ items, total: options.evaluationTotal ?? items.length });
    }
  }

  it('dismisses only the current reconciliation note and keeps genuine warnings', async () => {
    const key = `guardian.reconciliation.u1.${ORGANIZATION_ID}`;
    localStorage.removeItem(key);
    signedIn.set({ id: 'u1' });
    const note = { id: 'one', at: '2026-09-08T08:00:00Z', created_versions: 2, deleted_objects: 1 };
    fixture.detectChanges();
    answer({model: overview({reconciliation_note: note})});
    await settle();
    expect(text('[data-reconciliation]')[0]).toContain('2 new versions and 1 deletion');
    element.querySelector<HTMLButtonElement>('[data-reconciliation] button')!.click();
    await settle();
    expect(localStorage.getItem(key)).toBe('one');
    expect(text('[data-reconciliation]')).toEqual([]);
    expect(text('[data-tile=health]')[0]).toContain('Webhook not configured');
    TestBed.inject(OverviewService).overview.set(overview({reconciliation_note: {...note, id:'two'}}));
    await settle();
    expect(text('[data-reconciliation]').length).toBe(1);
    localStorage.removeItem(key);
    signedIn.set(null);
  });

  it('does not count missing pages as unmonitored changes', async () => {
    fixture.detectChanges();
    answer({ outages: [outage('cg1')], evaluationTotal: 210 });
    await settle();
    expect(text('[data-tile=""]')[1]).toContain('Open Impact to load older evaluations');
    expect(text('[data-latest] tbody tr td:last-child')[1]).toBe('Not loaded');
  });

  const failure = (id: string, failedAt: string, title = 'Non-destructive restore') => ({
    id,
    title,
    detail: 'Failed at action 1 of 1',
    failed_at: failedAt,
    compensation_available: false,
  });

  it('lists what needs attention now: ongoing impact, approvals and backup problems', async () => {
    fixture.detectChanges();
    answer({
      outages: [outage('cg1'), outage('cg9', { state: 'recovered', flagged: 'possibly' })],
    });
    await settle();

    expect(text('[data-need] b')).toEqual([
      'AP disconnected on 3 devices after the push.',
      'Restore of WLAN Corp to version 6',
      'Webhook not configured',
    ]);
    expect(text('[data-need] app-pill')[0]).toContain('Impact · ongoing');
    // The suspected change is named by its own title from the feed.
    expect(text('[data-need] [data-need-text]')[0]).toContain('Network template updated · Campus access');
    expect(element.querySelector('[data-need]')?.classList).toContain('bad');
    // Backup health is the first summary tile.
    expect(text('[data-tile=health]')[0]).toContain('Backup needs attention');
    expect(text('[data-tile=health]')[0]).toContain('Webhook not configured');
  });

  it('folds failed restores into one row that an operator can dismiss', async () => {
    fixture.detectChanges();
    answer({
      model: overview({
        pending_approvals: [],
        safety_net: [],
        counts: { ...overview().counts, failed_restores: 3, pending_approvals: 0 },
        failed_restores: [
          failure('op-1', '2026-09-06T08:00:00Z'),
          failure('op-2', '2026-09-07T08:00:00Z'),
          failure('op-3', '2026-09-07T09:00:00Z', 'Exact point-in-time restore'),
        ],
      }),
      outages: [],
    });
    await settle();

    expect(text('[data-need] app-pill')).toEqual(['3 restores failed']);
    expect(text('[data-need] b')).toEqual([
      '2 non-destructive and 1 exact point-in-time restores stopped part way',
    ]);
    const dismiss = Array.from(element.querySelectorAll('[data-need] button')).find((b) =>
      b.textContent?.includes('Dismiss all 3'),
    ) as HTMLButtonElement;
    dismiss.click();
    for (const id of ['op-1', 'op-2', 'op-3']) {
      httpMock
        .expectOne(
          (r) =>
            r.method === 'POST' &&
            r.url === `/api/v1/organizations/${ORGANIZATION_ID}/restores/${id}/dismissal`,
        )
        .flush({});
    }
    await fixture.whenStable();
    httpMock
      .expectOne((r) => r.url === OVERVIEW_URL)
      .flush(overview({ pending_approvals: [], safety_net: [], failed_restores: [] }));
    await settle();
    expect(text('[data-attention-count]')).toEqual(['nothing waiting']);
  });

  it('sums up outcomes: the trend, what was watched and what was followed by impact', async () => {
    fixture.detectChanges();
    const changes = [
      ...overview().change_groups,
      summary('cg3', '2026-09-08T05:00:00Z', 'none', {
        object_types: ['wlans'],
        impact_validation: 'excluded',
        impact_validation_reason: 'Webhook settings',
      }),
    ];
    answer({ changes });
    await settle();

    const tiles = text('[data-tile=""]');
    expect(tiles[0]).toContain('3');
    expect(tiles[0]).toContain('▲ 2');
    expect(tiles[0]).toContain('vs the 24 hours before');
    expect(tiles[1]).toContain('2 of 3');
    expect(tiles[1]).toContain('1 not monitored: Webhook settings');
    expect(tiles[2]).toContain('Followed by impact1');
    expect(tiles[2]).toContain('1 ongoing · 0 recovered');
    expect(tiles[3]).toContain('0 failed · 1 waiting for approval');
  });

  it('draws each change on a lane of its kind, colored by its outcome', async () => {
    fixture.detectChanges();
    answer();
    await settle();

    // The lanes are drawn by the shipped kit; the label carries the same facts.
    expect(element.querySelector('[data-activity]')?.getAttribute('aria-label')).toBe(
      '2 changes in the last 24 hours by kind of object: Network templates 1, WLANs 1. 1 followed by likely impact.',
    );
    expect(text('[data-who] tbody td:first-child')[0]).toBe('j.mercer');
    expect(element.textContent).not.toContain('Counts the first ten objects');
  });

  it('says when large changes make the most changed objects approximate', async () => {
    fixture.detectChanges();
    const objects = Array.from({ length: 10 }, (_, i) => ({
      logical_object_id: `o${i}`,
      object_type: 'wlans',
      object_name: `WLAN ${i}`,
    }));
    answer({
      changes: [
        summary('cg1', '2026-09-08T08:12:00Z', 'none', {
          object_types: ['wlans'],
          object_count: 12,
          objects,
        }),
      ],
    });
    await settle();
    expect(text('[data-most] tbody td:first-child')).toContain('WLAN 0');
    expect(element.textContent).toContain('Counts the first ten objects of larger changes.');
  });

  it('marks the latest changes with their outcome', async () => {
    fixture.detectChanges();
    answer();
    await settle();

    expect(text('[data-latest] tbody tr a:not([data-verdict-link])')).toEqual([
      'Network template updated · Campus access',
      'WLAN updated · Corp',
    ]);
    // Each outcome the detection reached leads to what it measured.
    expect(
      [...element.querySelectorAll('[data-latest] [data-verdict-link]')].map((a) =>
        a.getAttribute('href'),
      ),
    ).toEqual(['/impact/cg1', '/impact/cg2']);
    expect(element.querySelector('[data-latest] tbody tr a')?.getAttribute('href')).toBe(
      '/changes/cg1',
    );
    expect(text('[data-latest] tbody tr td:last-child')).toEqual(['Likely impact · ongoing', 'No impact']);
  });

  it('says impact is unavailable rather than none when the detection does not answer', async () => {
    fixture.detectChanges();
    answer({ outages: 'fail' });
    await settle();
    expect(text('[data-tile=""]')[2]).toContain('Outage detection unavailable');
    // The table falls back to what the change summary knows.
    expect(text('[data-latest] tbody tr td:last-child')).toEqual([
      'No impact detected',
      'Critical impact · −29',
    ]);
  });

  it('asks the server for the past and shows nothing that only has a present', async () => {
    const instant = new Date('2026-09-01T12:00:00Z');
    time.setAsOf(instant);
    fixture.detectChanges();
    httpMock
      .expectOne((r) => r.url === OVERVIEW_URL && r.params.get('as_of') === instant.toISOString())
      .flush(overview({ historical: true, pending_approvals: [], safety_net: [] }));
    httpMock
      .expectOne((r) => r.url === CHANGES_URL && r.params.get('as_of') === instant.toISOString())
      .flush({ items: [], total: 0 });
    httpMock.expectNone((r) => r.url === OUTAGES_URL);
    await settle();

    expect(element.querySelector('[data-need]')).toBeNull();
    expect(element.querySelector('#attention-heading')).toBeNull();
    expect(text('[data-tile=health]')[0]).toContain('Not shown for a past instant');
    expect(text('[data-tile=""]')[1]).toContain('Not shown for a past instant');
  });

  it('asks for onboarding rather than describing an organization that does not exist', async () => {
    organizationStub.selected.set(null);
    organizationStub.isEmpty.set(true);
    fixture.detectChanges();
    await settle();
    expect(text('#overview-empty')).toEqual(['No organization onboarded yet']);
    expect(element.textContent).toContain('Open organization setup');
  });

  it('shows a viewer the waiting restores without a button the route would refuse', async () => {
    canOperate = false;
    fixture.detectChanges();
    answer({
      model: overview({ failed_restores: [failure('op-9', '2026-09-08T08:00:00Z')] }),
      outages: [],
    });
    await settle();

    const restoreLinks = Array.from(element.querySelectorAll('a')).filter((a) =>
      (a.getAttribute('href') ?? '').startsWith('/restores'),
    );
    expect(restoreLinks).toEqual([]);
    const list = text('[data-need]').join(' ');
    expect(list).toContain('Non-destructive restore');
    expect(list).toContain(
      'You are signed in as a viewer. An operator or administrator can review or dismiss it.',
    );
    expect(element.querySelectorAll('[data-need] button').length).toBe(0);
  });
});
