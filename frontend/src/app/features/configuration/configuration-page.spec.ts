import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { TimeContextService } from '../../core/time-context.service';
import { DiffService } from '../history/diff.service';
import { ConfigurationObject, ConfigurationVersion, ObjectQuery } from '../history/history.model';
import { HistoryService } from '../history/history.service';
import { RestoreDialogService } from '../restore/restore-dialog.service';
import { ConfigurationPage, plural } from './configuration-page';

function object(id: string, overrides: Partial<ConfigurationObject> = {}): ConfigurationObject {
  return {
    id,
    scope: 'org',
    object_type: 'wlans',
    current_mist_id: `mist-${id}`,
    site_mist_id: null,
    name: id,
    is_deleted: false,
    current_version: 1,
    updated_at: '2026-11-29T10:00:00Z',
    ...overrides,
  };
}

function version(n: number, overrides: Partial<ConfigurationVersion> = {}): ConfigurationVersion {
  return {
    id: `v${n}`,
    version: n,
    event: n === 1 ? 'initial' : 'updated',
    configuration: {},
    changed_fields: n === 1 ? [] : ['vlan_id'],
    is_deleted: false,
    observed_at: `2026-11-2${n}T10:00:00Z`,
    actor: n === 1 ? null : 'sam@example.com',
    audit_id: null,
    ...overrides,
  };
}

describe('ConfigurationPage', () => {
  let fixture: ComponentFixture<ConfigurationPage>;
  let element: HTMLElement;
  let objectCalls: ObjectQuery[];
  let compareCalls: [string, string][];
  let opened: unknown[];
  let operator: boolean;
  let versions: Record<string, ConfigurationVersion[]>;
  let orgObjects: ConfigurationObject[];

  beforeEach(async () => {
    objectCalls = [];
    compareCalls = [];
    opened = [];
    operator = true;
    orgObjects = [
      object('Corp'),
      object('Guest'),
      object('Campus', { object_type: 'networktemplates' }),
      object('Paris', { object_type: 'sites', current_mist_id: 'site-paris' }),
      object('Lyon', { object_type: 'sites', current_mist_id: 'site-lyon', is_deleted: true }),
    ];
    versions = {
      Corp: [version(3), version(2), version(1)],
      Lyon: [version(2, { is_deleted: true, event: 'deleted' }), version(1)],
    };
    const history: Partial<HistoryService> = {
      facets: async () => ({
        types: [],
        sites: [
          { id: 'site-paris', name: 'Paris', count: 3 },
          { id: 'site-lyon', name: 'Lyon', count: 1 },
        ],
      }),
      objects: async (_org: string, query: ObjectQuery = {}) => {
        objectCalls.push(query);
        if (query.q) return { items: [object('Corp')], total: 1 };
        if (query.scope === 'site') {
          return {
            items: [
              object('Paris-Staff', { scope: 'site', site_mist_id: 'site-paris' }),
              object('Paris-Guest', { scope: 'site', site_mist_id: 'site-paris' }),
            ],
            total: 2,
          };
        }
        return { items: orgObjects, total: orgObjects.length };
      },
      object: async (_org: string, id: string) => {
        const found = orgObjects.find((candidate) => candidate.id === id);
        if (!found) throw new Error('missing');
        return found;
      },
      versions: async (_org: string, id: string) => ({
        items: versions[id] ?? [],
        total: versions[id]?.length ?? 0,
      }),
    };
    await TestBed.configureTestingModule({
      imports: [ConfigurationPage],
      providers: [
        provideRouter([]),
        {
          provide: OrganizationContextService,
          useValue: { selected: signal({ id: 'org-1', name: 'TM-LAB' }) },
        },
        { provide: AuthService, useValue: { can: () => operator, user: signal(null) } },
        { provide: TimeContextService, useValue: { isHistorical: signal(false) } },
        { provide: HistoryService, useValue: history },
        {
          provide: DiffService,
          useValue: {
            raw: async (_org: string, from: string, to: string) => {
              compareCalls.push([from, to]);
              return {
                before: { ssid: 'Corp', vlan_id: 10, auth: { type: 'psk' } },
                after: { ssid: 'Corp', vlan_id: 20, auth: { type: 'eap' } },
                line_count: 6,
                from_version: null,
                to_version: null,
              };
            },
          },
        },
        {
          provide: RestoreDialogService,
          useValue: { open: (request: unknown) => opened.push(request) },
        },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ConfigurationPage);
    element = fixture.nativeElement as HTMLElement;
  });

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
    const found = Array.from(element.querySelectorAll('button')).find((node) =>
      (node.textContent ?? '').replace(/\s+/g, ' ').trim().startsWith(label),
    );
    if (!found) throw new Error(`No button ${label}`);
    return found as HTMLButtonElement;
  }

  it('pluralizes type labels', () => {
    expect(plural('WLAN')).toBe('WLANs');
    expect(plural('Application policy')).toBe('Application policies');
    expect(plural('Site settings')).toBe('Site settings');
  });

  it('shows a skeleton, then the organization by type and the sites with a deleted one marked', async () => {
    fixture.detectChanges();
    expect(element.querySelectorAll('[data-pane=tree] [data-slot=skeleton]').length).toBeGreaterThan(0);
    await settle();
    expect(objectCalls[0]).toEqual(
      expect.objectContaining({ scope: 'org', includeDeleted: false, sort: 'name', limit: 500 }),
    );
    const summaries = text('.tree summary');
    expect(summaries[0]).toBe('Organization 3');
    expect(summaries).toContain('Sites 2');
    expect(summaries).toContain('Paris 3');
    expect(text('[data-deleted-site]')).toEqual(['Lyon deleted']);
    expect(text('.blank .h3')).toEqual(['Choose an object']);
  });

  it('reads a site only when its branch is opened', async () => {
    fixture.detectChanges();
    await settle();
    expect(objectCalls.some((query) => query.scope === 'site')).toBe(false);
    const paris = Array.from(element.querySelectorAll('details')).find((node) =>
      node.querySelector('summary')?.textContent?.includes('Paris'),
    ) as HTMLDetailsElement;
    paris.open = true;
    paris.dispatchEvent(new Event('toggle'));
    await settle();
    expect(objectCalls.find((query) => query.scope === 'site')).toEqual(
      expect.objectContaining({ siteId: 'site-paris' }),
    );
    expect(text('button.node')).toEqual(
      expect.arrayContaining(['Site', 'Paris-Guest', 'Paris-Staff']),
    );
  });

  it('searches by name and asks for deleted objects when the switch is on', async () => {
    fixture.detectChanges();
    await settle();
    const search = element.querySelector('input[type=search]') as HTMLInputElement;
    search.value = 'corp';
    search.dispatchEvent(new Event('input'));
    await settle();
    expect(objectCalls.at(-1)).toEqual(expect.objectContaining({ q: 'corp' }));
    expect(text('[data-pane=tree] [role=status]')[0]).toBe('1 object found');

    (element.querySelector('[role=switch]') as HTMLButtonElement).click();
    await settle();
    expect(objectCalls.filter((query) => query.includeDeleted).length).toBeGreaterThanOrEqual(2);
    expect(element.querySelector('[role=switch]')?.getAttribute('aria-checked')).toBe('true');
  });

  it('opens an object from the tree into the address', async () => {
    fixture.detectChanges();
    await settle();
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    button('Corp').click();
    expect(navigate).toHaveBeenCalledWith(['/configuration'], { queryParams: { object: 'Corp' } });
  });

  it('compares the previous version with the current one and offers to restore it', async () => {
    fixture.componentRef.setInput('object', 'Corp');
    fixture.detectChanges();
    await settle();
    expect(text('#object-title')).toEqual(['Corp']);
    expect(text('.crumbs li')).toEqual(['Organization', 'WLANs']);
    expect(text('[data-meta]')[0]).toMatch(
      /^WLAN · 3 versions since .* · last changed .* by sam@example.com$/,
    );
    expect(compareCalls).toEqual([['v2', 'v3']]);
    expect(text('[data-diff-note]')).toEqual([
      'Restoring version 2 would bring back the struck-out lines (−) and drop the marked ones (+).',
    ]);
    // One colored JSON document: each changed value inside its own object.
    expect(text('app-json-diff-view [data-kind=removed] del')).toEqual([
      'Removed: "vlan_id": 10,',
      'Removed: "type": "psk"',
    ]);
    expect(text('app-json-diff-view [data-kind=added] ins')).toEqual([
      'Added: "vlan_id": 20,',
      'Added: "type": "eap"',
    ]);
    expect(text('[data-legend] > span')).toEqual(['− Version 2', '+ Version 3 (current)']);
    expect(element.querySelector('[data-version][aria-pressed=true]')?.textContent).toContain(
      'Version 2',
    );

    button('Restore version 2').click();
    expect(opened).toEqual([
      {
        kind: 'restore',
        choices: [
          expect.objectContaining({
            logical_object_id: 'Corp',
            object_type: 'wlans',
            name: 'Corp',
            at: '2026-11-22T10:00:00Z',
          }),
        ],
      },
    ]);
  });

  it('follows the versions asked for in the address', async () => {
    fixture.componentRef.setInput('object', 'Corp');
    fixture.componentRef.setInput('version', 'v1');
    fixture.componentRef.setInput('compare', 'v2');
    fixture.detectChanges();
    await settle();
    expect(compareCalls).toEqual([['v1', 'v2']]);
    // Neither side is current, so there is no note promising what a restore would do.
    expect(text('[data-diff-note]')).toEqual([]);
    expect(button('Restore version 1')).toBeTruthy();
  });

  it('restores a deleted object as it was last captured', async () => {
    fixture.componentRef.setInput('object', 'Lyon');
    fixture.detectChanges();
    await settle();
    expect(text('[data-pane=object] app-pill')).toEqual(['Deleted']);
    expect(compareCalls).toEqual([]);
    expect(text('[data-compare] p')[0]).toContain(
      'Version 1 is the last version captured before it was deleted.',
    );
    button('Restore').click();
    expect(opened).toEqual([
      {
        kind: 'restore',
        choices: [expect.objectContaining({ logical_object_id: 'Lyon', at: null })],
      },
    ]);
  });

  it('lets viewers compare versions without a restore button', async () => {
    operator = false;
    fixture.componentRef.setInput('object', 'Corp');
    fixture.detectChanges();
    await settle();
    expect(compareCalls).toEqual([['v2', 'v3']]);
    expect(element.querySelector('[data-restore]')).toBeNull();
  });

  it('says when the object asked for does not exist', async () => {
    fixture.componentRef.setInput('object', 'missing');
    fixture.detectChanges();
    await settle();
    expect(text('.blank .h3')).toEqual(['This object was not found']);
  });
});
