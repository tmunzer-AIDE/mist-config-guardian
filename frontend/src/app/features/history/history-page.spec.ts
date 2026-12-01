import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { API_ROOT } from '../../core/api';
import { AuthService } from '../../core/auth.service';
import { Organization } from '../../core/organization.model';
import { OrganizationContextService } from '../../core/organization-context.service';
import { SiteContextService } from '../../core/site-context.service';
import { TimeContextService } from '../../core/time-context.service';
import { UiStateService } from '../../core/ui-state.service';
import { AiStatus } from './ai-assist.service';
import { ConfigurationDiff, DiffEntry, DiffSection } from './diff.model';
import { ConfigurationObject, ConfigurationVersion } from './history.model';
import { HistoryPage } from './history-page';
import { RestoreDialogService } from '../restore/restore-dialog.service';

@Component({ selector: 'app-blank', template: '' })
class Blank {}

const ORGANIZATION = { id: 'org-1', name: 'Northwind Retail' } as unknown as Organization;
const OTHER_ORGANIZATION = { id: 'org-2', name: 'Contoso' } as unknown as Organization;

const AI_STATUS: AiStatus = { enabled: true, automatic_summaries: false };

function object(id: string, name: string, isDeleted = false): ConfigurationObject {
  return {
    id,
    scope: 'org',
    object_type: 'wlan',
    current_mist_id: '4d0e1111-2222-3333-4444-5555666677b2',
    site_mist_id: null,
    name,
    is_deleted: isDeleted,
    current_version: 15,
    updated_at: '2026-09-07T09:12:00Z',
  };
}

function version(id: string, n: number): ConfigurationVersion {
  return {
    id,
    version: n,
    event: n === 1 ? 'initial' : 'updated',
    configuration: {},
    changed_fields: [],
    is_deleted: false,
    observed_at: `2026-09-0${n}T09:12:00Z`,
    actor: 'j.mercer',
    audit_id: null,
  };
}

function entry(field: string, section: string, notable = false): DiffEntry {
  return {
    field,
    kind: 'MODIFIED',
    before: 'Indoor-Std-5G',
    after: 'Indoor-Dense-6G',
    note: 'A different RF plan now governs 6 APs.',
    section,
    notable,
    secret: false,
    secret_unknown: false,
    reordered: false,
  };
}

function section(key: string, name: string, entries: DiffEntry[], included: boolean): DiffSection {
  return {
    key,
    name,
    path: `${key}{}`,
    counts: { changed: entries.length || 3, added: 0, modified: entries.length || 3, removed: 0 },
    detail: '3 modified',
    notable: 0,
    entries: included ? entries : [],
    entries_included: included,
  };
}

function diff(overrides: Partial<ConfigurationDiff> = {}): ConfigurationDiff {
  return {
    mode: 'chips',
    summary: '3 fields changed · 0 added · 3 modified · 0 removed',
    counts: { changed: 3, added: 0, modified: 3, removed: 0 },
    entries: [],
    notable: [],
    sections: [],
    entries_included: true,
    truncated: false,
    secret_fields: 0,
    from_version: null,
    to_version: null,
    ...overrides,
  };
}

describe('HistoryPage', () => {
  let http: HttpTestingController;
  let ui: UiStateService;
  /** Off by default, so the restore actions stay out of every other test. */
  let restorable = false;

  beforeEach(async () => {
    try {
      localStorage.clear();
    } catch {
      // Storage is unavailable in the test environment; selection still applies.
    }
    restorable = false;
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([{ path: '**', component: Blank }]),
        { provide: AuthService, useValue: { can: () => restorable, user: () => null } },
      ],
    });
    http = TestBed.inject(HttpTestingController);
    ui = TestBed.inject(UiStateService);
    const organizations = TestBed.inject(OrganizationContextService);
    const loaded = organizations.load();
    http
      .expectOne((request) => request.url === '/api/v1/organizations')
      .flush({ items: [ORGANIZATION], total: 1 });
    await loaded;
  });

  /**
   * Drain the promise chain a response starts — the HTTP callback, the service
   * continuation, and the component's own await all land on separate turns —
   * then render what they produced.
   */
  async function settle(fixture: ComponentFixture<HistoryPage>): Promise<void> {
    for (let pass = 0; pass < 4; pass += 1) {
      await fixture.whenStable();
      fixture.detectChanges();
    }
    await fixture.whenStable();
  }

  /** Create the page and answer the object, version, and metadata requests. */
  async function open(
    versions: ConfigurationVersion[],
    meta: ConfigurationDiff,
    subject: ConfigurationObject = object('obj-1', 'NW-Corp'),
  ): Promise<ComponentFixture<HistoryPage>> {
    const fixture = TestBed.createComponent(HistoryPage);
    fixture.detectChanges();
    http.expectOne(`${API_ROOT}/ai/status`).flush(AI_STATUS);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items: [subject], total: 1 });
    await settle(fixture);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: versions, total: versions.length });
    await settle(fixture);

    http
      .expectOne(
        (request) =>
          request.url === '/api/v1/organizations/org-1/diff' &&
          request.params.get('include_entries') === 'false',
      )
      .flush(meta);
    await settle(fixture);
    showVersions(fixture);
    return fixture;
  }

  function showLibrary(fixture: ComponentFixture<HistoryPage>): void {
    const back = [...fixture.nativeElement.querySelectorAll('button')].find((button: any) =>
      button.textContent.includes('All objects'),
    ) as HTMLButtonElement | undefined;
    back?.click();
    fixture.detectChanges();
  }
  function showVersions(fixture: ComponentFixture<HistoryPage>): void {
    const page = fixture.componentInstance as unknown as { library(): boolean };
    if (!page.library()) return;
    const name = comparisonName(fixture);
    const object = [...fixture.nativeElement.querySelectorAll('.object-link')].find(
      (button: any) => button.textContent.trim() === name,
    ) as HTMLButtonElement | undefined;
    if (!object) {
      throw new Error(`Expected an object link for "${name}" in the Configuration library`);
    }
    object.click();
    fixture.detectChanges();
  }
  function libraryFilter(fixture: ComponentFixture<HistoryPage>): HTMLInputElement {
    showLibrary(fixture);
    return fixture.nativeElement.querySelector('.filter-input');
  }
  function comparisonName(fixture: ComponentFixture<HistoryPage>): string | undefined {
    return (
      fixture.componentInstance as unknown as { selectedObject(): ConfigurationObject | null }
    ).selectedObject()?.name;
  }

  function pins(fixture: ComponentFixture<HistoryPage>): HTMLButtonElement[][] {
    showVersions(fixture);
    const element = fixture.nativeElement as HTMLElement;
    return [...element.querySelectorAll('.version')].map((row) => [
      ...row.querySelectorAll<HTMLButtonElement>('.pin'),
    ]);
  }

  function pinned(fixture: ComponentFixture<HistoryPage>): string[] {
    return pins(fixture).map((row) =>
      row
        .map((pin, index) =>
          pin.getAttribute('aria-pressed') === 'true' ? (index === 0 ? 'A' : 'B') : '',
        )
        .join(''),
    );
  }

  // ---- object rail: server-side search and paging -------------------------

  /** Create the page with an object rail of `total` matches, page one flushed. */
  async function openRail(items: ConfigurationObject[], total: number) {
    const fixture = TestBed.createComponent(HistoryPage);
    fixture.detectChanges();
    http.expectOne(`${API_ROOT}/ai/status`).flush(AI_STATUS);
    const first = http.expectOne(
      (request) => request.url === '/api/v1/organizations/org-1/objects',
    );
    first.flush({ items, total });
    await settle(fixture);
    return { fixture, first };
  }

  function railText(fixture: ComponentFixture<HistoryPage>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  /** Open the page with `?object=` already set, as a notification link does. */
  async function openDeepLinked(objectId: string, items: ConfigurationObject[], total: number) {
    // The page reads the link from the route snapshot in its constructor, so
    // the URL has to carry it before the component exists.
    await TestBed.inject(Router).navigate([], { queryParams: { object: objectId } });
    const fixture = TestBed.createComponent(HistoryPage);
    fixture.detectChanges();
    http.expectOne(`${API_ROOT}/ai/status`).flush(AI_STATUS);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items, total });
    await settle(fixture);
    return fixture;
  }

  it('keeps a deep-linked object that sorts past the page it loaded', async () => {
    // obj-99 matches the filters but falls on a later page, so the rail does
    // not contain it. Replacing the selection would quietly open a different
    // object than the link named.
    const fixture = await openDeepLinked('obj-99', [object('obj-1', 'NW-Corp')], 124);

    const versions = http.expectOne(
      (request) => request.url === '/api/v1/organizations/org-1/objects/obj-99/versions',
    );
    expect(versions.request.method).toBe('GET');
    http.expectNone((request) => request.url.includes('/objects/obj-1/versions'));
    versions.flush({ items: [], total: 0 });

    // The rail cannot describe an object it does not hold, so the object is
    // resolved on its own — otherwise the comparison panel has no name to show
    // and renders nothing at all.
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-99')
      .flush(object('obj-99', 'Deep Linked WLAN'));
    await settle(fixture);

    const panel = (fixture.nativeElement as HTMLElement).querySelector('.panel-name');
    expect(panel?.textContent).toContain('Deep Linked WLAN');
  });

  it('re-resolves the compared object when a new page stops holding it', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 124);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: [], total: 0 });
    await settle(fixture);
    http.expectNone((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1');

    // The selection does not change here — the page under it does. A search
    // narrows the rail to something else while the comparison stays open.
    const filter = libraryFilter(fixture);
    filter!.value = 'guest';
    filter!.dispatchEvent(new Event('input'));
    await new Promise((resolve) => setTimeout(resolve, 320));
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items: [object('obj-7', 'Guest WLAN')], total: 1 });
    await settle(fixture);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1')
      .flush(object('obj-1', 'NW-Corp'));
    await settle(fixture);

    expect(comparisonName(fixture)).toContain('NW-Corp');
  });

  it('ignores a resolver failure for an object that is no longer selected', async () => {
    // A read for the deep-linked object is left in flight while the selection
    // moves on and a second read succeeds for a different object.
    const fixture = await openDeepLinked('obj-99', [object('obj-1', 'NW-Corp')], 124);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-99/versions')
      .flush({ items: [], total: 0 });
    const stale = http.expectOne(
      (request) => request.url === '/api/v1/organizations/org-1/objects/obj-99',
    );
    await settle(fixture);

    showLibrary(fixture);
    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('.object-link')!
      .click();
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: [], total: 0 });
    await settle(fixture);

    // A search pushes the now-selected object off the rail, so it is resolved
    // on its own and the panel is named from that.
    const filter = libraryFilter(fixture);
    filter!.value = 'guest';
    filter!.dispatchEvent(new Event('input'));
    await new Promise((resolve) => setTimeout(resolve, 320));
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items: [object('obj-7', 'Guest WLAN')], total: 1 });
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1')
      .flush(object('obj-1', 'NW-Corp'));
    await settle(fixture);
    expect(comparisonName(fixture)).toContain('NW-Corp');

    // The abandoned read fails last. It describes an object nobody is looking
    // at, so it must not blank the panel that is on screen.
    stale.flush('gone', { status: 404, statusText: 'Not Found' });
    await settle(fixture);

    expect(comparisonName(fixture)).toContain('NW-Corp');
  });

  it('lets an abandoned read finish without disowning the one that replaced it', async () => {
    const objectsUrl = '/api/v1/organizations/org-1/objects';
    const detailUrl = `${objectsUrl}/obj-1`;

    async function search(term: string, items: ConfigurationObject[]): Promise<void> {
      const filter = libraryFilter(fixture);
      filter!.value = term;
      filter!.dispatchEvent(new Event('input'));
      await new Promise((resolve) => setTimeout(resolve, 320));
      await settle(fixture);
      http.expectOne((request) => request.url === objectsUrl).flush({ items, total: 124 });
      await settle(fixture);
    }

    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 124);
    http
      .expectOne((request) => request.url === `${detailUrl}/versions`)
      .flush({ items: [], total: 0 });
    await settle(fixture);

    // Off the rail: the first read starts. It is never answered until later.
    await search('guest', [object('obj-7', 'Guest WLAN')]);
    const abandoned = http.expectOne((request) => request.url === detailUrl);

    // Back on the rail, which abandons that read, then off it again, which
    // starts a second one for the very same object.
    await search('', [object('obj-1', 'NW-Corp')]);
    await search('guest', [object('obj-7', 'Guest WLAN')]);
    // Deliberately left in flight, and not consumed by an expectation: the
    // assertion at the end counts what is still outstanding.
    expect(http.match((request) => request.url === detailUrl)).toHaveLength(1);

    // The abandoned read answers last. Its cleanup names an id, and that id
    // now belongs to the read that replaced it.
    abandoned.flush(object('obj-1', 'NW-Corp'));
    await settle(fixture);

    // Any later run of the resolver must still see a read in flight.
    const more = [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].find(
      (node) => (node.textContent ?? '').includes('Load more'),
    ) as HTMLButtonElement;
    more.click();
    await settle(fixture);
    http
      .expectOne((request) => request.url === objectsUrl)
      .flush({ items: [object('obj-8', 'Lab')], total: 124 });
    await settle(fixture);

    // With the cleanup keyed on the id rather than the read, the abandoned
    // one disowns its replacement and a third request goes out for the same
    // object.
    expect(http.match((request) => request.url === detailUrl)).toHaveLength(0);
  });

  it('does not re-fetch an object the rail already describes', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 124);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: [], total: 0 });
    await settle(fixture);

    http.expectNone((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1');
    expect(comparisonName(fixture)).toContain('NW-Corp');
  });

  it('selects the first row only when nothing is selected yet', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 124);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: [], total: 0 });
    await settle(fixture);

    // A search that hides the object being compared must not end the
    // comparison, so the selection survives a page it is absent from.
    const filter = libraryFilter(fixture);
    filter!.value = 'guest';
    filter!.dispatchEvent(new Event('input'));
    await new Promise((resolve) => setTimeout(resolve, 320));
    await settle(fixture);

    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items: [object('obj-7', 'Guest WLAN')], total: 1 });
    await settle(fixture);

    http.expectNone((request) => request.url.includes('/objects/obj-7/versions'));
  });

  it('reads the rail one page at a time and says how much it is showing', async () => {
    const page = [object('obj-1', 'NW-Corp'), object('obj-2', 'Guest')];
    const { fixture, first } = await openRail(page, 124);

    expect(first.request.params.get('limit')).toBe('50');
    expect(first.request.params.get('skip')).toBe('0');
    expect(railText(fixture)).toContain('Showing 2 of 124');

    const more = [...fixture.nativeElement.querySelectorAll('button')].find(
      (node: HTMLButtonElement) => (node.textContent ?? '').includes('Load more'),
    ) as HTMLButtonElement;
    more.click();
    await settle(fixture);

    const next = http.expectOne((request) => request.url === '/api/v1/organizations/org-1/objects');
    expect(next.request.params.get('skip')).toBe('2');
    next.flush({ items: [object('obj-3', 'Lab')], total: 124 });
    await settle(fixture);

    // Appended, not replaced: the object being compared stays on screen.
    expect(railText(fixture)).toContain('Showing 3 of 124');
    expect(fixture.nativeElement.querySelectorAll('.object-link').length).toBe(3);
  });

  it('sends the filter to the server rather than narrowing the page it holds', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 124);

    const filter = libraryFilter(fixture);
    filter!.value = 'guest';
    filter!.dispatchEvent(new Event('input'));
    // The term trails the keystroke by a debounce.
    http.expectNone((request) => request.url === '/api/v1/organizations/org-1/objects');
    await new Promise((resolve) => setTimeout(resolve, 320));
    await settle(fixture);

    const search = http.expectOne(
      (request) => request.url === '/api/v1/organizations/org-1/objects',
    );
    expect(search.request.params.get('q')).toBe('guest');
    // A new term is a new list, read from the first row.
    expect(search.request.params.get('skip')).toBe('0');
    search.flush({ items: [object('obj-7', 'Guest WLAN')], total: 1 });
    await settle(fixture);

    expect(fixture.nativeElement.querySelectorAll('.object-link').length).toBe(1);
    expect(railText(fixture)).toContain('Showing 1 of 1');
  });

  it('shows a site filter chosen on another page once the site options arrive', async () => {
    TestBed.inject(SiteContextService).select('org-1', 'site-1');
    const { fixture, first } = await openRail([object('obj-1', 'NW-Corp')], 1);
    expect(first.request.params.get('site_id')).toBe('site-1');

    // The options answer after the page has rendered, as they do over a network.
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/facets')
      .flush({
        types: [],
        sites: [
          { id: 'site-2', name: 'London', count: 3 },
          { id: 'site-1', name: 'Paris', count: 1 },
        ],
      });
    await settle(fixture);

    const select: HTMLSelectElement = fixture.nativeElement.querySelector(
      'select[aria-label="Site"]',
    );
    expect(select.value).toBe('site-1');
    expect(select.selectedOptions[0].textContent).toContain('Paris');
  });

  it('offers no further page once the rail holds every match', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 1);
    const labels = [...fixture.nativeElement.querySelectorAll('button')].map(
      (node: HTMLButtonElement) => node.textContent ?? '',
    );

    expect(labels.some((label: string) => label.includes('Load more'))).toBe(false);
    expect(railText(fixture)).toContain('Showing 1 of 1');
  });

  it('defaults to the two newest versions and re-pins A on demand', async () => {
    const versions = [version('v-3', 3), version('v-2', 2), version('v-1', 1)];
    const fixture = await open(versions, diff());
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/diff')
      .flush(diff({ entries: [entry('rf_template_id', 'rf')] }));
    await settle(fixture);

    // Newest is B, previous is A.
    expect(pinned(fixture)).toEqual(['B', 'A', '']);

    // A is independently selectable: pin the oldest version to A.
    pins(fixture)[2][0].click();
    await settle(fixture);

    expect(pinned(fixture)).toEqual(['B', '', 'A']);
    const reload = http.expectOne(
      (request) =>
        request.url === '/api/v1/organizations/org-1/diff' &&
        request.params.get('include_entries') === 'false',
    );
    expect(reload.request.params.get('from_version_id')).toBe('v-1');
    expect(reload.request.params.get('to_version_id')).toBe('v-3');
    reload.flush(diff());
  });

  // ---- restore entry points ------------------------------------------------

  /** The restore control each version row offers, or its stand-in text. */
  function restoreActions(fixture: ComponentFixture<HistoryPage>): (string | null)[] {
    return [...(fixture.nativeElement as HTMLElement).querySelectorAll('.version')].map((row) => {
      const action = row.querySelector('.version-restore') ?? row.querySelector('.version-current');
      return action === null ? null : (action.textContent ?? '').replace(/\s+/g, ' ').trim();
    });
  }

  async function openRestorable(
    versions: ConfigurationVersion[],
    subject?: ConfigurationObject,
  ): Promise<ComponentFixture<HistoryPage>> {
    restorable = true;
    const fixture = await open(versions, diff(), subject);
    http.expectOne((request) => request.url === '/api/v1/organizations/org-1/diff').flush(diff());
    await settle(fixture);
    return fixture;
  }

  it('offers a restore per version, and nothing for the one the object already holds', async () => {
    const fixture = await openRestorable([version('v-3', 3), version('v-2', 2), version('v-1', 1)]);

    // The newest version is the live one: a plan for it would hold no actions.
    expect(restoreActions(fixture)).toEqual([
      'Current version — nothing to restore.',
      'Restore v2',
      'Restore v1',
    ]);
  });

  it('no longer offers the header action that restored whichever version was pinned', async () => {
    // It read the B pin, which defaults to the newest version, so it planned
    // nothing. Which version it meant was never visible from its label either.
    const fixture = await openRestorable([version('v-3', 3), version('v-2', 2)]);

    const labels = [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].map(
      (node) => (node.textContent ?? '').trim(),
    );
    expect(labels).not.toContain('Restore this version');
  });

  it('restores a deleted object from the newest version it has', async () => {
    // Nothing is live to match, so the newest version recreates it.
    const fixture = await openRestorable(
      [version('v-2', 2), version('v-1', 1)],
      object('obj-1', 'NW-Corp', true),
    );

    expect(restoreActions(fixture)).toEqual(['Restore v2', 'Restore v1']);
  });

  it('opens the restore flow for the version whose own button was pressed', async () => {
    const fixture = await openRestorable([version('v-3', 3), version('v-2', 2), version('v-1', 1)]);

    const rows = [...(fixture.nativeElement as HTMLElement).querySelectorAll('.version')];
    rows[2].querySelector<HTMLButtonElement>('.version-restore')!.click();
    await settle(fixture);

    // The restore dialog opens on that object, as it was when that version was captured.
    const request = TestBed.inject(RestoreDialogService).request();
    expect(request?.kind).toBe('restore');
    const choice = request?.kind === 'restore' ? request.choices[0] : null;
    expect(choice?.logical_object_id).toBe('obj-1');
    expect(choice?.at).toBe('2026-09-01T09:12:00Z');
  });

  it('forgets the object and versions on screen when the organization changes', async () => {
    // Identifiers belong to the organization they were read from; under
    // another they name nothing, and reads for them can only fail.
    const fixture = await open([version('v-2', 2), version('v-1', 1)], diff());
    http.expectOne((request) => request.url === '/api/v1/organizations/org-1/diff').flush(diff());
    await settle(fixture);

    const organizations = TestBed.inject(OrganizationContextService);
    const reloaded = organizations.load(true);
    http
      .expectOne((request) => request.url === '/api/v1/organizations')
      .flush({ items: [ORGANIZATION, OTHER_ORGANIZATION], total: 2 });
    await reloaded;
    organizations.select('org-2');
    await settle(fixture);

    http.expectNone((request) =>
      request.url.startsWith('/api/v1/organizations/org-2/objects/obj-1'),
    );
    http.expectNone((request) => request.url === '/api/v1/organizations/org-2/diff');
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-2/objects')
      .flush({ items: [object('obj-9', 'Contoso-Guest')], total: 1 });
    await settle(fixture);
    // The new organization's own first object is what gets read next.
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-2/objects/obj-9/versions')
      .flush({ items: [], total: 0 });
    await settle(fixture);

    expect(ui.error()).toBeNull();
  });

  it('moves the selection with j and k, but never from inside a text field', async () => {
    const versions = [version('v-3', 3), version('v-2', 2), version('v-1', 1)];
    const fixture = await open(versions, diff());
    http.expectOne((request) => request.url === '/api/v1/organizations/org-1/diff').flush(diff());
    await settle(fixture);

    const element = fixture.nativeElement as HTMLElement;
    const filter = libraryFilter(fixture);
    expect(filter).not.toBeNull();

    // A keystroke typed into the filter is text, not a command.
    filter?.dispatchEvent(new KeyboardEvent('keydown', { key: 'j', bubbles: true }));
    await settle(fixture);
    expect(pinned(fixture)).toEqual(['B', 'A', '']);

    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'j', bubbles: true }));
    await settle(fixture);
    expect(pinned(fixture)).toEqual(['', 'B', 'A']);

    http
      .expectOne(
        (request) =>
          request.url === '/api/v1/organizations/org-1/diff' &&
          request.params.get('include_entries') === 'false',
      )
      .flush(diff());
    await settle(fixture);

    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', bubbles: true }));
    await settle(fixture);
    expect(pinned(fixture)).toEqual(['B', 'A', '']);
  });

  it('fetches a section body only when the section is opened', async () => {
    const versions = [version('v-3', 3), version('v-2', 2)];
    const sections = [section('networks', 'Networks', [], false), section('bgp', 'BGP', [], false)];
    const fixture = await open(
      versions,
      diff({
        mode: 'sections',
        counts: { changed: 14, added: 3, modified: 10, removed: 1 },
        summary: '14 fields changed · 3 added · 10 modified · 1 removed',
        entries_included: false,
        sections,
      }),
    );

    // The first section opens on arrival and is the only body requested.
    const first = http.expectOne(
      (request) =>
        request.url === '/api/v1/organizations/org-1/diff' &&
        request.params.get('sections') !== null,
    );
    expect(first.request.params.get('sections')).toBe('networks');
    first.flush(
      diff({
        mode: 'sections',
        sections: [
          section('networks', 'Networks', [entry('corp-data.subnet', 'networks')], true),
          section('bgp', 'BGP', [], false),
        ],
      }),
    );
    await settle(fixture);

    const element = fixture.nativeElement as HTMLElement;
    const heads = [...element.querySelectorAll<HTMLButtonElement>('.section-head')];
    expect(heads.length).toBe(2);
    expect(heads[0].getAttribute('aria-expanded')).toBe('true');
    expect(element.textContent).toContain('corp-data.subnet');

    heads[1].click();
    await settle(fixture);

    const second = http.expectOne(
      (request) =>
        request.url === '/api/v1/organizations/org-1/diff' &&
        request.params.get('sections') === 'bgp',
    );
    second.flush(
      diff({
        mode: 'sections',
        sections: [section('bgp', 'BGP', [entry('local_as', 'bgp')], true)],
      }),
    );
    await settle(fixture);

    expect(element.textContent).toContain('local_as');
    // Re-opening a loaded section asks for nothing more.
    heads[1].click();
    await settle(fixture);
    heads[1].click();
    await settle(fixture);
    http.expectNone(
      (request) =>
        request.url === '/api/v1/organizations/org-1/diff' &&
        request.params.get('sections') === 'bgp',
    );
  });

  it('degrades to the quiet unavailable note when AI answers 409', async () => {
    const versions = [version('v-3', 3), version('v-2', 2)];
    const fixture = await open(versions, diff());
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/diff')
      .flush(diff({ entries: [entry('rf_template_id', 'rf')] }));
    await settle(fixture);

    const element = fixture.nativeElement as HTMLElement;
    const run = element.querySelector<HTMLButtonElement>('.ai-run');
    expect(run?.textContent?.trim()).toBe('Summarise these 3 changes');

    run?.click();
    await settle(fixture);

    http
      .expectOne(`${API_ROOT}/ai/diff-summary`)
      .flush({ detail: 'AI assist is disabled' }, { status: 409, statusText: 'Conflict' });
    await settle(fixture);

    // Advisory only: no shell error banner, and the comparison still stands.
    expect(ui.error()).toBeNull();
    expect(element.querySelector('.ai-run')).toBeNull();
    expect(element.querySelector('.ai-off-text')?.textContent).toContain('not configured');
    expect(element.querySelector('.card-field')?.textContent).toContain('rf_template_id');
  });

  it('summarises automatically when the status every role can read says so', async () => {
    // The settings endpoint is administrator-only: reading it left viewers and
    // operators never knowing AI was on, so they never got a summary unasked.
    const fixture = TestBed.createComponent(HistoryPage);
    fixture.detectChanges();
    http.expectNone(`${API_ROOT}/ai/settings`);
    http.expectOne(`${API_ROOT}/ai/status`).flush({ enabled: true, automatic_summaries: true });
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects')
      .flush({ items: [object('obj-1', 'NW-Corp')], total: 1 });
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-1/objects/obj-1/versions')
      .flush({ items: [version('v-2', 2), version('v-1', 1)], total: 2 });
    await settle(fixture);
    http
      .expectOne(
        (request) =>
          request.url.endsWith('/diff') && request.params.get('include_entries') === 'false',
      )
      .flush(diff());
    await settle(fixture);
    http.expectOne((request) => request.url === '/api/v1/organizations/org-1/diff').flush(diff());
    await settle(fixture);

    expect(http.expectOne(`${API_ROOT}/ai/diff-summary`).request.method).toBe('POST');
  });

  // ---- library controls ----------------------------------------------------

  const objectsUrl = '/api/v1/organizations/org-1/objects';

  function select(fixture: ComponentFixture<HistoryPage>, label: string): HTMLSelectElement {
    return (fixture.nativeElement as HTMLElement).querySelector(`select[aria-label="${label}"]`)!;
  }

  async function choose(fixture: ComponentFixture<HistoryPage>, label: string, value: string) {
    select(fixture, label).value = value;
    select(fixture, label).dispatchEvent(new Event('change'));
    await settle(fixture);
  }

  function emptyRow(fixture: ComponentFixture<HistoryPage>): string {
    return (
      (fixture.nativeElement as HTMLElement).querySelector('tbody td')?.textContent ?? ''
    ).trim();
  }

  function answerFacets(organizationId: string, types: string[]): void {
    http
      .expectOne(
        (request) => request.url === `/api/v1/organizations/${organizationId}/objects/facets`,
      )
      .flush({ types: types.map((id) => ({ id, name: id.toUpperCase(), count: 1 })), sites: [] });
  }

  it('keeps the library on screen while its own controls refine the list', async () => {
    // The shell hides the page while it tracks a load, and a hidden search box
    // loses focus: everything typed after the first pause went nowhere.
    const fixture = TestBed.createComponent(HistoryPage);
    fixture.detectChanges();
    http.expectOne(`${API_ROOT}/ai/status`).flush(AI_STATUS);
    // Arriving is the one read the shell covers.
    expect(ui.label()).toBe('Loading configuration objects');
    http
      .expectOne((request) => request.url === objectsUrl)
      .flush({ items: [object('obj-1', 'NW-Corp')], total: 1 });
    await settle(fixture);
    expect(ui.loading()).toBe(false);

    const table = () => (fixture.nativeElement as HTMLElement).querySelector('.library-table')!;
    const filter = fixture.nativeElement.querySelector('.filter-input') as HTMLInputElement;
    filter.value = 'NW';
    filter.dispatchEvent(new Event('input'));
    await new Promise((resolve) => setTimeout(resolve, 320));
    await settle(fixture);

    const search = http.expectOne((request) => request.url === objectsUrl);
    expect(ui.loading()).toBe(false);
    expect(table().getAttribute('aria-busy')).toBe('true');
    search.flush({ items: [object('obj-1', 'NW-Corp')], total: 1 });
    await settle(fixture);
    expect(table().getAttribute('aria-busy')).toBe('false');

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('.sort-heading')!
      .click();
    await settle(fixture);
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    expect(ui.loading()).toBe(false);
  });

  it('clears the type and scope filters when the organization changes', async () => {
    // Another organization holds other types. Kept, the filter emptied the
    // list behind a select that could no longer show it.
    const organizations = TestBed.inject(OrganizationContextService);
    const reloaded = organizations.load(true);
    http
      .expectOne((request) => request.url === '/api/v1/organizations')
      .flush({ items: [ORGANIZATION, OTHER_ORGANIZATION], total: 2 });
    await reloaded;
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 1);
    answerFacets('org-1', ['wlan', 'psk']);
    await settle(fixture);

    await choose(fixture, 'Object type', 'psk');
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await choose(fixture, 'Scope', 'org');
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);

    organizations.select('org-2');
    await settle(fixture);
    answerFacets('org-2', ['wlan']);
    const listed = http.expectOne(
      (request) => request.url === '/api/v1/organizations/org-2/objects',
    );
    expect(listed.request.params.has('object_type')).toBe(false);
    expect(listed.request.params.has('scope')).toBe(false);
    listed.flush({ items: [], total: 0 });
    await settle(fixture);

    expect(select(fixture, 'Object type').selectedOptions[0].textContent?.trim()).toBe(
      'All object types',
    );
    expect(select(fixture, 'Scope').value).toBe('');
  });

  it('shows the chosen type again once its option comes back', async () => {
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 1);
    answerFacets('org-1', ['wlan', 'psk']);
    await settle(fixture);
    await choose(fixture, 'Object type', 'psk');
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);

    // The options are read again with deleted objects, and that read fails...
    const toggle = () =>
      [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].find((button) =>
        /Show deleted|Including deleted/.test(button.textContent ?? ''),
      )!;
    toggle().click();
    await settle(fixture);
    http
      .expectOne((request) => request.url === `${objectsUrl}/facets`)
      .flush({ detail: 'boom' }, { status: 503, statusText: 'Unavailable' });
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);

    // ...then answers, with the chosen type among them.
    toggle().click();
    await settle(fixture);
    answerFacets('org-1', ['wlan', 'psk']);
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);

    expect(select(fixture, 'Object type').value).toBe('psk');
  });

  it('says what an empty list was narrowed by', async () => {
    const { fixture } = await openRail([], 0);
    answerFacets('org-1', ['wlan']);
    await settle(fixture);
    // Deleted objects are left out by default, so an empty list does not mean
    // that nothing is stored.
    expect(emptyRow(fixture)).toBe('No live objects stored. Deleted objects are hidden.');

    [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')]
      .find((button) => (button.textContent ?? '').includes('Show deleted'))!
      .click();
    await settle(fixture);
    http
      .match((request) => request.url === `${objectsUrl}/facets`)
      .forEach((request) =>
        request.flush({ types: [{ id: 'wlan', name: 'WLAN', count: 1 }], sites: [] }),
      );
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);
    expect(emptyRow(fixture)).toBe('No stored objects yet.');

    await choose(fixture, 'Object type', 'wlan');
    http.expectOne((request) => request.url === objectsUrl).flush({ items: [], total: 0 });
    await settle(fixture);
    expect(emptyRow(fixture)).toBe('No objects match these filters.');
  });

  it("drops the previous organization's objects before reading the next", async () => {
    const organizations = TestBed.inject(OrganizationContextService);
    const reloaded = organizations.load(true);
    http
      .expectOne((request) => request.url === '/api/v1/organizations')
      .flush({ items: [ORGANIZATION, OTHER_ORGANIZATION], total: 2 });
    await reloaded;
    const { fixture } = await openRail([object('obj-1', 'NW-Corp')], 1);

    organizations.select('org-2');
    await settle(fixture);
    http
      .expectOne((request) => request.url === '/api/v1/organizations/org-2/objects')
      .flush({ detail: 'boom' }, { status: 503, statusText: 'Unavailable' });
    await settle(fixture);

    // The read failed and says so; what is left must not be org-1's catalogue
    // presented under org-2.
    expect(ui.error()?.title).toContain('Loading configuration objects');
    expect(railText(fixture)).not.toContain('NW-Corp');
    expect(railText(fixture)).not.toContain('Showing 1 of 1');
  });

  it('returns to now on arrival, so an instant it does not show cannot block a restore', async () => {
    // The library reads live state and has no time bar. Left historical, the
    // restore buttons were disabled, and the API refused their writes, by an
    // instant chosen on another page that nothing here could undo.
    const time = TestBed.inject(TimeContextService);
    time.setAsOf(new Date('2026-09-01T12:00:00Z'));

    const fixture = await openRestorable([version('v-3', 3), version('v-2', 2), version('v-1', 1)]);

    expect(time.isHistorical()).toBe(false);
    const restore = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      '.version-restore',
    );
    expect(restore?.disabled).toBe(false);
  });
});
