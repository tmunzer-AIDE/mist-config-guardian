import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { Router } from '@angular/router';

import { AuthService } from '../../core/auth.service';
import { ClockService } from '../../core/clock.service';
import { OrganizationContextService } from '../../core/organization-context.service';
import { TimeContextService } from '../../core/time-context.service';
import { typeLabel } from '../../shared/change-impact';
import { ExplainChange } from '../../shared/explain-change';
import { JsonDiffView } from '../../shared/json-diff-view';
import { RawConfigurationDiff } from '../history/diff.model';
import { DiffService } from '../history/diff.service';
import { ConfigurationObject, ConfigurationVersion, ObjectFacets } from '../history/history.model';
import { HistoryService } from '../history/history.service';
import { RestoreDialogService } from '../restore/restore-dialog.service';
import { SkeletonLines } from '../../shared/skeleton-lines';
import { PageHead } from '../../shared/page-head';
import { Pill } from '../../shared/status';

/** The API's largest page of objects. */
const PAGE = 500;
/** Versions listed before "older versions". */
const VERSIONS_SHOWN = 10;

/** "WLAN template" → "WLAN templates", "Application policy" → "Application policies". */
export function plural(label: string): string {
  if (/s$/i.test(label)) return label;
  if (/[^aeiou]y$/i.test(label)) return `${label.slice(0, -1)}ies`;
  return `${label}s`;
}

interface TypeGroup {
  type: string;
  label: string;
  objects: ConfigurationObject[];
}

/** The objects of one site, read when its branch is opened. */
interface SiteBranch {
  state: 'loading' | 'ready' | 'failed';
  groups: TypeGroup[];
  total: number;
  shown: number;
}

interface SiteRow {
  id: string;
  name: string;
  count: number;
  deleted: ConfigurationObject | null;
  /** The site object itself, for its settings and history. */
  object: ConfigurationObject | null;
}

interface VersionRow {
  version: ConfigurationVersion;
  title: string;
  tag: string;
  when: string;
  fields: string;
}

function groupByType(objects: ConfigurationObject[]): TypeGroup[] {
  const groups = new Map<string, ConfigurationObject[]>();
  for (const object of objects) {
    const list = groups.get(object.object_type) ?? [];
    list.push(object);
    groups.set(object.object_type, list);
  }
  return [...groups.entries()]
    .map(([type, list]) => ({
      type,
      label: plural(typeLabel(type)),
      objects: [...list].sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/**
 * Configuration: the backup, organized as Mist is. Open an object to see its
 * versions, compare two of them, and restore one.
 */
@Component({
  selector: 'app-configuration-page',
  imports: [JsonDiffView, SkeletonLines, ExplainChange, PageHead, Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './configuration-page.html',
  styleUrl: './configuration-page.scss',
})
export class ConfigurationPage {
  private readonly router = inject(Router);
  private readonly organizations = inject(OrganizationContextService);
  private readonly history = inject(HistoryService);
  private readonly diffs = inject(DiffService);
  private readonly auth = inject(AuthService);
  private readonly restoreDialog = inject(RestoreDialogService);
  private readonly time = inject(TimeContextService);
  protected readonly clock = inject(ClockService);

  /** `?object=` the object open on the right. */
  readonly object = input<string>();
  /** `?version=` the version shown on the left of the comparison. */
  readonly version = input<string>();
  /** `?compare=` the version it is compared with. */
  readonly compare = input<string>();

  protected readonly includeDeleted = signal(false);
  protected readonly query = signal('');

  // The tree
  protected readonly facets = signal<ObjectFacets | null>(null);
  private readonly orgObjects = signal<ConfigurationObject[] | null>(null);
  private readonly orgTotal = signal(0);
  protected readonly treeFailed = signal(false);
  protected readonly branches = signal<ReadonlyMap<string, SiteBranch>>(new Map());
  protected readonly results = signal<ConfigurationObject[] | null>(null);
  protected readonly resultsTotal = signal(0);
  private treeRequest = 0;
  private searchRequest = 0;

  // The object
  protected readonly selected = signal<ConfigurationObject | null>(null);
  protected readonly versions = signal<ConfigurationVersion[] | null>(null);
  protected readonly objectFailed = signal(false);
  protected readonly allVersions = signal(false);
  protected readonly diff = signal<RawConfigurationDiff | null>(null);
  protected readonly diffBusy = signal(false);
  protected readonly diffFailed = signal(false);
  protected readonly retry = signal(0);
  private objectRequest = 0;

  protected readonly canRestore = computed(
    () => this.auth.can('operator') && !this.time.isHistorical(),
  );

  // ------------------------------------------------------------------ tree

  protected readonly orgGroups = computed(() =>
    groupByType((this.orgObjects() ?? []).filter((object) => object.object_type !== 'sites')),
  );
  protected readonly orgCount = computed(() =>
    this.orgGroups().reduce((sum, group) => sum + group.objects.length, 0),
  );
  protected readonly orgCapped = computed(() => this.orgTotal() > (this.orgObjects()?.length ?? 0));

  protected readonly sites = computed<SiteRow[]>(() => {
    const siteObjects = (this.orgObjects() ?? []).filter(
      (object) => object.object_type === 'sites',
    );
    const byMistId = new Map(siteObjects.map((object) => [object.current_mist_id, object]));
    const rows = new Map<string, SiteRow>();
    for (const site of this.facets()?.sites ?? []) {
      const object = byMistId.get(site.id) ?? null;
      rows.set(site.id, {
        id: site.id,
        name: object?.name ?? site.name,
        count: site.count,
        deleted: object?.is_deleted ? object : null,
        object,
      });
    }
    // A site with no objects of its own yet still shows.
    for (const object of siteObjects) {
      if (!rows.has(object.current_mist_id)) {
        rows.set(object.current_mist_id, {
          id: object.current_mist_id,
          name: object.name,
          count: 0,
          deleted: object.is_deleted ? object : null,
          object,
        });
      }
    }
    return [...rows.values()].sort((a, b) => a.name.localeCompare(b.name));
  });

  protected readonly siteNames = computed(
    () => new Map(this.sites().map((site) => [site.id, site.name])),
  );

  protected readonly empty = computed(
    () => this.orgObjects() !== null && this.orgCount() === 0 && this.sites().length === 0,
  );

  // ------------------------------------------------------------------ object

  protected readonly location = computed(() => {
    const object = this.selected();
    if (!object) return [];
    const type = plural(typeLabel(object.object_type));
    if (object.scope === 'org' || !object.site_mist_id) {
      return object.object_type === 'sites' ? ['Sites'] : ['Organization', type];
    }
    return ['Sites', this.siteNames().get(object.site_mist_id) ?? object.site_mist_id, type];
  });

  /** Newest first, as the API answers. */
  private readonly ordered = computed(() => this.versions() ?? []);
  private readonly current = computed(() => this.ordered()[0] ?? null);

  protected readonly meta = computed(() => {
    const object = this.selected();
    const versions = this.ordered();
    if (!object) return '';
    const parts = [typeLabel(object.object_type)];
    if (versions.length) {
      const first = versions[versions.length - 1];
      parts.push(
        `${versions.length} ${versions.length === 1 ? 'version' : 'versions'} since ${this.clock.date(first.observed_at)}`,
      );
      const latest = versions[0];
      parts.push(
        `${latest.is_deleted ? 'deleted' : 'last changed'} ${this.clock.when(latest.observed_at)}${latest.actor ? ` by ${latest.actor}` : ''}`,
      );
    }
    return parts.join(' · ');
  });

  protected readonly versionRows = computed<VersionRow[]>(() => {
    const versions = this.ordered();
    return versions.map((version, index) => {
      const tags: string[] = [];
      if (index === 0) tags.push(version.is_deleted ? 'deleted' : 'current');
      else if (version.event === 'restored') tags.push('restored');
      if (version.event === 'initial') tags.push('first backup');
      const fields = version.changed_fields;
      return {
        version,
        title: `Version ${version.version}`,
        tag: tags.join(' · '),
        when: `${this.clock.when(version.observed_at)}${version.actor ? ` · ${version.actor}` : ''}`,
        fields: fields.length
          ? `${fields.slice(0, 2).join(', ')}${fields.length > 2 ? ` +${fields.length - 2} fields` : ''}`
          : '',
      };
    });
  });

  protected readonly visibleVersionRows = computed(() =>
    this.allVersions() ? this.versionRows() : this.versionRows().slice(0, VERSIONS_SHOWN),
  );

  /** The version on the left: the one asked for, else the one before the current one. */
  protected readonly left = computed<ConfigurationVersion | null>(() => {
    const versions = this.ordered().filter((version) => !version.is_deleted);
    const asked = this.version();
    return versions.find((version) => version.id === asked) ?? versions[1] ?? versions[0] ?? null;
  });

  /** What it is compared with: the one asked for, else the current version, else the one before. */
  protected readonly right = computed<ConfigurationVersion | null>(() => {
    const left = this.left();
    const versions = this.ordered().filter((version) => !version.is_deleted);
    const asked = this.compare();
    const chosen = versions.find((version) => version.id === asked && version.id !== left?.id);
    if (chosen) return chosen;
    if (left && versions[0] && versions[0].id !== left.id) return versions[0];
    const index = left ? versions.findIndex((version) => version.id === left.id) : -1;
    return index >= 0 ? (versions[index + 1] ?? null) : null;
  });

  protected readonly compareOptions = computed(() => {
    const left = this.left();
    const newest = this.ordered().find((version) => !version.is_deleted);
    return this.ordered()
      .filter((version) => !version.is_deleted && version.id !== left?.id)
      .map((version) => ({
        id: version.id,
        label: `Version ${version.version}${version.id === newest?.id ? ' (current)' : ''}`,
      }));
  });

  protected readonly deleted = computed(
    () => this.current()?.is_deleted === true || this.selected()?.is_deleted === true,
  );

  protected readonly restoreLabel = computed(() => {
    if (this.deleted()) return 'Restore';
    const left = this.left();
    const current = this.current();
    return left && current && left.id !== current.id ? `Restore version ${left.version}` : '';
  });

  protected readonly label = (version: ConfigurationVersion | null) => {
    if (!version) return '';
    return version.id === this.current()?.id
      ? `Version ${version.version} (current)`
      : `Version ${version.version}`;
  };

  /** The comparison to explain, oldest version first so "added" means what the change added. */
  protected readonly explainPair = computed(() => {
    const organization = this.organizations.selected()?.id;
    const left = this.left();
    const right = this.right();
    if (!organization || !left || !right) return null;
    const [from, to] = left.version <= right.version ? [left, right] : [right, left];
    return { organization, from: from.id, to: to.id };
  });

  protected readonly diffNote = computed(() => {
    const left = this.left();
    const current = this.current();
    if (!this.diff() || !left) return '';
    return left.id !== current?.id && this.right()?.id === current?.id
      ? `Restoring version ${left.version} would bring back the struck-out lines (−) and drop the marked ones (+).`
      : '';
  });

  constructor() {
    effect(() => {
      const org = this.organizations.selected()?.id;
      const includeDeleted = this.includeDeleted();
      untracked(() => {
        if (org) void this.loadTree(org, includeDeleted);
      });
    });
    effect(() => {
      const org = this.organizations.selected()?.id;
      const query = this.query().trim();
      const includeDeleted = this.includeDeleted();
      untracked(() => {
        if (org) void this.search(org, query, includeDeleted);
      });
    });
    effect(() => {
      const org = this.organizations.selected()?.id;
      const id = this.object();
      untracked(() => {
        if (org) void this.loadObject(org, id ?? null);
      });
    });
    effect((cleanup) => {
      const org = this.organizations.selected()?.id;
      const left = this.left();
      const right = this.right();
      this.retry();
      let active = true;
      cleanup(() => (active = false));
      untracked(() => {
        this.diff.set(null);
        this.diffFailed.set(false);
        this.diffBusy.set(false);
        if (!org || !left || !right) return;
        this.diffBusy.set(true);
        this.diffs.raw(org, left.id, right.id).then(
          (diff) => {
            if (!active) return;
            this.diff.set(diff);
            this.diffBusy.set(false);
          },
          () => {
            if (!active) return;
            this.diffFailed.set(true);
            this.diffBusy.set(false);
          },
        );
      });
    });
  }

  // ------------------------------------------------------------------ loading

  private async loadTree(org: string, includeDeleted: boolean): Promise<void> {
    const request = ++this.treeRequest;
    this.treeFailed.set(false);
    this.branches.set(new Map());
    try {
      const [facets, objects] = await Promise.all([
        this.history.facets(org, includeDeleted),
        this.history.objects(org, {
          scope: 'org',
          includeDeleted,
          sort: 'name',
          direction: 'asc',
          limit: PAGE,
        }),
      ]);
      if (request !== this.treeRequest) return;
      this.facets.set(facets);
      this.orgObjects.set(objects.items);
      this.orgTotal.set(objects.total);
    } catch {
      if (request !== this.treeRequest) return;
      this.treeFailed.set(true);
      this.orgObjects.set(this.orgObjects() ?? []);
    }
  }

  protected openSite(site: SiteRow, event: Event): void {
    const open = (event.target as HTMLDetailsElement).open;
    const org = this.organizations.selected()?.id;
    const branch = this.branches().get(site.id);
    if (!open || !org || (branch && branch.state !== 'failed')) return;
    void this.loadSite(org, site.id);
  }

  private async loadSite(org: string, siteId: string): Promise<void> {
    const request = this.treeRequest;
    const set = (branch: SiteBranch) =>
      this.branches.update((map) => new Map(map).set(siteId, branch));
    set({ state: 'loading', groups: [], total: 0, shown: 0 });
    try {
      const page = await this.history.objects(org, {
        scope: 'site',
        siteId,
        includeDeleted: this.includeDeleted(),
        sort: 'name',
        direction: 'asc',
        limit: PAGE,
      });
      if (request !== this.treeRequest) return;
      set({
        state: 'ready',
        groups: groupByType(page.items),
        total: page.total,
        shown: page.items.length,
      });
    } catch {
      if (request !== this.treeRequest) return;
      set({ state: 'failed', groups: [], total: 0, shown: 0 });
    }
  }

  protected retrySite(siteId: string): void {
    const org = this.organizations.selected()?.id;
    if (org) void this.loadSite(org, siteId);
  }

  private async search(org: string, query: string, includeDeleted: boolean): Promise<void> {
    const request = ++this.searchRequest;
    if (!query) {
      this.results.set(null);
      return;
    }
    try {
      const page = await this.history.objects(org, {
        q: query,
        includeDeleted,
        sort: 'name',
        direction: 'asc',
        limit: 100,
      });
      if (request !== this.searchRequest) return;
      this.results.set(page.items);
      this.resultsTotal.set(page.total);
    } catch {
      if (request === this.searchRequest) {
        this.results.set([]);
        this.resultsTotal.set(0);
      }
    }
  }

  private async loadObject(org: string, id: string | null): Promise<void> {
    const request = ++this.objectRequest;
    this.objectFailed.set(false);
    this.allVersions.set(false);
    if (!id) {
      this.selected.set(null);
      this.versions.set(null);
      return;
    }
    if (this.selected()?.id !== id) {
      this.selected.set(null);
      this.versions.set(null);
    }
    try {
      const [object, versions] = await Promise.all([
        this.history.object(org, id),
        this.history.versions(org, id),
      ]);
      if (request !== this.objectRequest) return;
      this.selected.set(object);
      this.versions.set(versions.items);
    } catch {
      if (request !== this.objectRequest) return;
      this.objectFailed.set(true);
    }
  }

  // ------------------------------------------------------------------ actions

  protected setQuery(event: Event): void {
    this.query.set((event.target as HTMLInputElement).value);
  }

  protected toggleDeleted(): void {
    this.includeDeleted.update((value) => !value);
  }

  protected open(object: ConfigurationObject): void {
    void this.router.navigate(['/configuration'], { queryParams: { object: object.id } });
  }

  protected pickVersion(version: ConfigurationVersion): void {
    if (version.is_deleted) return;
    void this.router.navigate(['/configuration'], {
      queryParams: { object: this.object(), version: version.id, compare: this.compare() ?? null },
    });
  }

  protected pickCompare(event: Event): void {
    const id = (event.target as HTMLSelectElement).value;
    void this.router.navigate(['/configuration'], {
      queryParams: { object: this.object(), version: this.left()?.id ?? null, compare: id },
    });
  }

  protected isOpen(object: ConfigurationObject): boolean {
    return object.id === this.object();
  }

  protected restore(): void {
    const object = this.selected();
    if (!object || !this.canRestore()) return;
    if (this.deleted()) {
      const latest = this.current();
      this.restoreDialog.open({
        kind: 'restore',
        choices: [
          {
            logical_object_id: object.id,
            object_type: object.object_type,
            name: object.name,
            at: null,
            context: `Deleted ${latest ? this.clock.when(latest.observed_at) : ''}${latest?.actor ? ` by ${latest.actor}` : ''}. Restores it as it was just before.`,
          },
        ],
      });
      return;
    }
    const version = this.left();
    if (!version || version.id === this.current()?.id) return;
    this.restoreDialog.open({
      kind: 'restore',
      choices: [
        {
          logical_object_id: object.id,
          object_type: object.object_type,
          name: object.name,
          at: version.observed_at,
          context: `Version ${version.version}, captured ${this.clock.when(version.observed_at)}${version.actor ? ` after a change by ${version.actor}` : ''}. Restores it as it was then.`,
        },
      ],
    });
  }

  protected readonly typeLabel = typeLabel;
}
