import { HttpClient } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { API_ROOT } from '../../core/api';

export type AlertChannelKind = 'email' | 'slack' | 'teams' | 'webhook';
export type AlertMinimumSeverity = 'info' | 'warn' | 'crit';

/**
 * One place alerts are sent. The URL and the signing secret are write-only:
 * the API answers with the URL's host and whether each is set, never the
 * values, because a Slack or Teams webhook URL is itself the credential.
 */
export interface AlertChannel {
  id: string;
  name: string;
  kind: AlertChannelKind;
  enabled: boolean;
  recipients: string[];
  url_host: string;
  url_set: boolean;
  signing_secret_set: boolean;
  minimum_severity: AlertMinimumSeverity;
  kinds: string[];
  organization_ids: string[];
  last_delivery_at: string | null;
  last_delivery_ok: boolean | null;
  last_delivery_detail: string | null;
  created_at: string;
  updated_at: string;
}

export interface AlertChannelList {
  items: AlertChannel[];
  kinds: string[];
  email_enabled: boolean;
  links_enabled: boolean;
}

/** A create or update body: an omitted `url` or `signing_secret` keeps the stored one. */
export interface AlertChannelDraft {
  name: string;
  kind: AlertChannelKind;
  enabled: boolean;
  recipients: string[];
  minimum_severity: AlertMinimumSeverity;
  kinds: string[];
  organization_ids: string[];
  url?: string;
  signing_secret?: string;
  clear_signing_secret?: boolean;
}

export interface AlertTestResult {
  ok: boolean;
  detail: string;
  checked_at: string;
}

export interface AlertDelivery {
  id: string;
  status: 'queued' | 'sent' | 'failed';
  attempts: number;
  last_error: string | null;
  created_at: string;
  sent_at: string | null;
  title: string | null;
  severity: string | null;
  kind: string | null;
  link: string | null;
}

const ROOT = `${API_ROOT}/settings/alert-channels`;

/** Administrator-managed alert channels. */
@Injectable({ providedIn: 'root' })
export class AlertsService {
  private readonly http = inject(HttpClient);
  private readonly state = signal<AlertChannelList | null>(null);

  readonly list = this.state.asReadonly();

  async load(): Promise<AlertChannelList> {
    const list = await firstValueFrom(this.http.get<AlertChannelList>(ROOT));
    this.state.set(list);
    return list;
  }

  async create(draft: AlertChannelDraft): Promise<AlertChannel> {
    const channel = await firstValueFrom(this.http.post<AlertChannel>(ROOT, draft));
    this.state.update((list) => (list ? { ...list, items: [...list.items, channel] } : list));
    return channel;
  }

  async update(id: string, draft: Partial<AlertChannelDraft>): Promise<AlertChannel> {
    const channel = await firstValueFrom(this.http.put<AlertChannel>(`${ROOT}/${id}`, draft));
    this.replace(channel);
    return channel;
  }

  async remove(id: string): Promise<void> {
    await firstValueFrom(this.http.delete<void>(`${ROOT}/${id}`));
    this.state.update((list) =>
      list ? { ...list, items: list.items.filter((item) => item.id !== id) } : list,
    );
  }

  async test(id: string): Promise<AlertTestResult> {
    const result = await firstValueFrom(this.http.post<AlertTestResult>(`${ROOT}/${id}/test`, {}));
    this.state.update((list) =>
      list
        ? {
            ...list,
            items: list.items.map((item) =>
              item.id === id
                ? {
                    ...item,
                    last_delivery_at: result.checked_at,
                    last_delivery_ok: result.ok,
                    last_delivery_detail: result.ok ? null : result.detail,
                  }
                : item,
            ),
          }
        : list,
    );
    return result;
  }

  async deliveries(id: string): Promise<AlertDelivery[]> {
    const page = await firstValueFrom(
      this.http.get<{ items: AlertDelivery[] }>(`${ROOT}/${id}/deliveries`),
    );
    return page.items;
  }

  private replace(channel: AlertChannel): void {
    this.state.update((list) =>
      list
        ? { ...list, items: list.items.map((item) => (item.id === channel.id ? channel : item)) }
        : list,
    );
  }
}
