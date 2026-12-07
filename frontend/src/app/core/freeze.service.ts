import { HttpClient } from '@angular/common/http';
import { computed, effect, inject, Injectable, signal, untracked } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { API_ROOT } from './api';
import { OrganizationContextService } from './organization-context.service';

export type FreezePhase = 'scheduled' | 'active' | 'ended';

/** A period an administrator declared during which nothing should change. */
export interface FreezeWindow {
  id: string;
  name: string;
  note: string;
  starts_at: string;
  ends_at: string;
  /** The organizations the freeze covers; empty covers every organization. */
  organization_ids: string[];
  phase: FreezePhase;
  /** Changes made inside the freeze so far. */
  changes: number;
  created_at: string;
  updated_at: string;
}

export interface FreezeDraft {
  name?: string;
  note?: string;
  starts_at?: string;
  ends_at?: string;
  organization_ids?: string[];
}

const ROOT = `${API_ROOT}/settings/freeze-windows`;

/** The freeze a moment falls in, if any. */
export function freezeAt(windows: readonly FreezeWindow[], at: string): FreezeWindow | null {
  const moment = Date.parse(at);
  return (
    windows.find(
      (window) => Date.parse(window.starts_at) <= moment && moment < Date.parse(window.ends_at),
    ) ?? null
  );
}

/**
 * Change freezes: the administrators' list, and the freezes that cover the
 * selected organization, which every page that shows changes reads.
 */
@Injectable({ providedIn: 'root' })
export class FreezeService {
  private readonly http = inject(HttpClient);
  private readonly organizations = inject(OrganizationContextService);
  private readonly state = signal<FreezeWindow[] | null>(null);
  private readonly coveringState = signal<FreezeWindow[]>([]);
  private readonly refreshed = signal(0);

  /** Every freeze, for administrators. Null until loaded. */
  readonly list = this.state.asReadonly();
  /** The freezes that cover the selected organization: scheduled, running, or ended in the last 30 days. */
  readonly covering = this.coveringState.asReadonly();
  /** The freeze the selected organization is in now. */
  readonly active = computed(
    () => this.coveringState().find((window) => window.phase === 'active') ?? null,
  );

  constructor() {
    effect((cleanup) => {
      const organizationId = this.organizations.selected()?.id;
      this.refreshed();
      let live = true;
      cleanup(() => (live = false));
      untracked(() => this.coveringState.set([]));
      if (!organizationId) return;
      // A freeze is an extra on the pages that read it: a failure leaves them as they were.
      firstValueFrom(
        this.http.get<{ items: FreezeWindow[] }>(
          `${API_ROOT}/organizations/${organizationId}/freeze-windows`,
        ),
      ).then(
        ({ items }) => live && this.coveringState.set(items),
        () => undefined,
      );
    });
  }

  async load(): Promise<FreezeWindow[]> {
    const { items } = await firstValueFrom(this.http.get<{ items: FreezeWindow[] }>(ROOT));
    this.state.set(items);
    return items;
  }

  async create(draft: FreezeDraft): Promise<FreezeWindow> {
    const created = await firstValueFrom(this.http.post<FreezeWindow>(ROOT, draft));
    this.state.update((list) => sorted([created, ...(list ?? [])]));
    this.refreshed.update((count) => count + 1);
    return created;
  }

  async update(id: string, draft: FreezeDraft): Promise<FreezeWindow> {
    const saved = await firstValueFrom(this.http.put<FreezeWindow>(`${ROOT}/${id}`, draft));
    this.state.update((list) =>
      sorted((list ?? []).map((item) => (item.id === id ? saved : item))),
    );
    this.refreshed.update((count) => count + 1);
    return saved;
  }

  async remove(id: string): Promise<void> {
    await firstValueFrom(this.http.delete<void>(`${ROOT}/${id}`));
    this.state.update((list) => list?.filter((item) => item.id !== id) ?? list);
    this.refreshed.update((count) => count + 1);
  }
}

/** The latest start first, as the API lists them. */
function sorted(list: FreezeWindow[]): FreezeWindow[] {
  return [...list].sort((a, b) => Date.parse(b.starts_at) - Date.parse(a.starts_at));
}
