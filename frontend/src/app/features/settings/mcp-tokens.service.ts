import { HttpClient } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { API_ROOT } from '../../core/api';

/**
 * An access token for the read-only MCP endpoint. The token itself is not
 * part of this: the API returns it once, in the answer to the create call,
 * and stores only a digest.
 */
export interface McpToken {
  id: string;
  name: string;
  last_four: string;
  organization_ids: string[];
  created_by: string;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface McpTokenList {
  items: McpToken[];
  /** The MCP endpoint's URL, or null when the deployment has no public URL set. */
  endpoint: string | null;
}

export interface McpTokenDraft {
  name: string;
  organization_ids: string[];
  expires_in_days: number | null;
}

const ROOT = `${API_ROOT}/settings/mcp-tokens`;

/** Administrator-managed access tokens for AI clients. */
@Injectable({ providedIn: 'root' })
export class McpTokensService {
  private readonly http = inject(HttpClient);
  private readonly state = signal<McpTokenList | null>(null);

  readonly list = this.state.asReadonly();

  async load(): Promise<McpTokenList> {
    const list = await firstValueFrom(this.http.get<McpTokenList>(ROOT));
    this.state.set(list);
    return list;
  }

  /** Create a token. The returned `token` is the only time its value exists outside the client that uses it. */
  async create(draft: McpTokenDraft): Promise<McpToken & { token: string }> {
    const created = await firstValueFrom(this.http.post<McpToken & { token: string }>(ROOT, draft));
    const { token: _secret, ...row } = created;
    this.state.update((list) => (list ? { ...list, items: [row, ...list.items] } : list));
    return created;
  }

  async revoke(id: string): Promise<void> {
    await firstValueFrom(this.http.delete<void>(`${ROOT}/${id}`));
    this.state.update((list) =>
      list ? { ...list, items: list.items.filter((item) => item.id !== id) } : list,
    );
  }
}
