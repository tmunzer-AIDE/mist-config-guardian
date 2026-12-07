import { HttpClient } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { API_ROOT } from '../../core/api';

/**
 * One organization and its Git mirror. The access token is not part of this:
 * the API stores it sealed and never returns it.
 */
export interface GitMirror {
  organization_id: string;
  organization_name: string;
  configured: boolean;
  enabled?: boolean;
  url?: string;
  branch?: string;
  username?: string;
  token_set?: boolean;
  last_commit?: string | null;
  last_sync_at?: string | null;
  last_success_at?: string | null;
  last_error?: string | null;
  commits_pushed?: number;
  files?: number;
}

/** What a push did, on top of the mirror as it is afterwards. */
export interface GitMirrorPush extends GitMirror {
  ok: boolean;
  detail: string;
  pushed_commits?: number;
  full?: boolean;
}

/** A change to a mirror. A missing or blank token keeps the stored one. */
export interface GitMirrorDraft {
  url?: string;
  branch?: string;
  username?: string;
  token?: string;
  enabled?: boolean;
}

const pathOf = (organizationId: string): string =>
  `${API_ROOT}/organizations/${organizationId}/git-mirror`;

/** Administrator-managed mirrors of each organization's configuration in a Git repository. */
@Injectable({ providedIn: 'root' })
export class GitMirrorsService {
  private readonly http = inject(HttpClient);
  private readonly state = signal<GitMirror[] | null>(null);

  readonly list = this.state.asReadonly();

  async load(): Promise<GitMirror[]> {
    const { items } = await firstValueFrom(
      this.http.get<{ items: GitMirror[] }>(`${API_ROOT}/settings/git-mirrors`),
    );
    this.state.set(items);
    return items;
  }

  async save(organizationId: string, draft: GitMirrorDraft): Promise<GitMirror> {
    const saved = await firstValueFrom(this.http.put<GitMirror>(pathOf(organizationId), draft));
    this.replace(saved);
    return saved;
  }

  /** Push now. A push that fails still answers: `ok` is false and `detail` says why. */
  async push(organizationId: string): Promise<GitMirrorPush> {
    const result = await firstValueFrom(
      this.http.post<GitMirrorPush>(`${pathOf(organizationId)}/sync`, null),
    );
    const { ok: _ok, detail: _detail, pushed_commits: _pushed, full: _full, ...mirror } = result;
    this.replace(mirror);
    return result;
  }

  async remove(organizationId: string): Promise<void> {
    await firstValueFrom(this.http.delete<void>(pathOf(organizationId)));
    this.state.update(
      (list) =>
        list?.map((item) =>
          item.organization_id === organizationId
            ? {
                organization_id: item.organization_id,
                organization_name: item.organization_name,
                configured: false,
              }
            : item,
        ) ?? list,
    );
  }

  private replace(mirror: GitMirror): void {
    this.state.update(
      (list) =>
        list?.map((item) => (item.organization_id === mirror.organization_id ? mirror : item)) ??
        list,
    );
  }
}
