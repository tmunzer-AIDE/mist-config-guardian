import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';

import { freezeAt, FreezeService, FreezeWindow } from './freeze.service';
import { OrganizationContextService } from './organization-context.service';

export function freezeWindow(change: Partial<FreezeWindow> = {}): FreezeWindow {
  return {
    id: 'f1',
    name: 'Year-end close',
    note: '',
    starts_at: '2026-12-24T18:00:00Z',
    ends_at: '2027-01-02T08:00:00Z',
    organization_ids: [],
    phase: 'active',
    changes: 0,
    created_at: '2026-12-01T09:00:00Z',
    updated_at: '2026-12-01T09:00:00Z',
    ...change,
  };
}

describe('FreezeService', () => {
  const selected = signal<{ id: string } | null>(null);
  let http: HttpTestingController;
  let service: FreezeService;

  beforeEach(() => {
    selected.set({ id: 'o1' });
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: OrganizationContextService, useValue: { selected } },
      ],
    });
    http = TestBed.inject(HttpTestingController);
    service = TestBed.inject(FreezeService);
  });

  afterEach(() => http.verify());

  async function settle(): Promise<void> {
    TestBed.tick();
    await Promise.resolve();
    await Promise.resolve();
  }

  it('reads the freezes that cover the selected organization, and again when it changes', async () => {
    await settle();
    http
      .expectOne('/api/v1/organizations/o1/freeze-windows')
      .flush({ items: [freezeWindow(), freezeWindow({ id: 'f2', phase: 'scheduled' })] });
    await settle();
    expect(service.covering().map((window) => window.id)).toEqual(['f1', 'f2']);
    expect(service.active()?.id).toBe('f1');

    selected.set({ id: 'o2' });
    await settle();
    expect(service.covering()).toEqual([]);
    http.expectOne('/api/v1/organizations/o2/freeze-windows').flush({ items: [] });
    await settle();
    expect(service.active()).toBeNull();
  });

  it('leaves the pages as they were when the freezes cannot be read', async () => {
    await settle();
    http
      .expectOne('/api/v1/organizations/o1/freeze-windows')
      .flush({ detail: 'nope' }, { status: 500, statusText: 'Server Error' });
    await settle();
    expect(service.covering()).toEqual([]);
  });

  it('keeps the administrators list in step with what they change', async () => {
    await settle();
    http.expectOne('/api/v1/organizations/o1/freeze-windows').flush({ items: [] });
    const loading = service.load();
    http.expectOne('/api/v1/settings/freeze-windows').flush({ items: [freezeWindow()] });
    await loading;

    const creating = service.create({ name: 'Audit' });
    const later = freezeWindow({ id: 'f2', name: 'Audit', starts_at: '2027-03-01T00:00:00Z' });
    http.expectOne({ method: 'POST', url: '/api/v1/settings/freeze-windows' }).flush(later);
    await creating;
    expect(service.list()?.map((window) => window.id)).toEqual(['f2', 'f1']);
    // What covers the organization may have changed too.
    await settle();
    http.expectOne('/api/v1/organizations/o1/freeze-windows').flush({ items: [] });

    const removing = service.remove('f1');
    http.expectOne({ method: 'DELETE', url: '/api/v1/settings/freeze-windows/f1' }).flush(null);
    await removing;
    expect(service.list()?.map((window) => window.id)).toEqual(['f2']);
    await settle();
    http.expectOne('/api/v1/organizations/o1/freeze-windows').flush({ items: [] });
  });

  it('finds the freeze a moment falls in: the start counts, the end does not', () => {
    const windows = [freezeWindow()];
    expect(freezeAt(windows, '2026-12-24T18:00:00Z')?.id).toBe('f1');
    expect(freezeAt(windows, '2026-12-31T23:59:00Z')?.id).toBe('f1');
    expect(freezeAt(windows, '2027-01-02T08:00:00Z')).toBeNull();
    expect(freezeAt(windows, '2026-12-24T17:59:59Z')).toBeNull();
    expect(freezeAt([], '2026-12-25T00:00:00Z')).toBeNull();
  });
});
