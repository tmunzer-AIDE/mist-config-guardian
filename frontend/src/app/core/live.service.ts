import { computed, Injectable, signal } from '@angular/core';
import { API_ROOT } from './api';

export interface Workspace {
  overview: number;
  changes: number;
  impact: number;
  unread: number;
  notification: string | null;
  backup_id: string | null;
  backup_kind: string | null;
  backup_status: string | null;
  checked_at: string | null;
}

interface InstrumentLive {
  connect(options: { url: string }): void;
  close(): void;
  sub<T>(topic: string, params: Record<string, string>, receive: (snapshot: T) => void): () => void;
}

declare global {
  interface Window { Live?: InstrumentLive; }
}

/** Instrument multiplexes subscriptions and reconnects with a fresh snapshot. */
@Injectable({ providedIn: 'root' })
export class LiveService {
  readonly overview = signal(0);
  readonly activity = signal(0);
  readonly backup = signal<{ org: string; status: string | null; kind: string | null } | null>(null);
  readonly checked = signal(0);
  readonly state = signal('offline');
  readonly label = computed(() => {
    const state = this.state();
    return state === 'connecting' ? 'Reconnecting' : state[0].toUpperCase() + state.slice(1);
  });

  connect(signedOut: () => void): () => void {
    const live = window.Live;
    if (!live) return () => {};
    const update = (event: Event) => this.state.set((event as CustomEvent<string>).detail);
    document.addEventListener('live:state', update);
    document.addEventListener('kit:signed-out', signedOut);
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
    live.connect({ url: `${scheme}//${location.host}${API_ROOT}/live` });
    return () => {
      document.removeEventListener('kit:signed-out', signedOut);
      document.removeEventListener('live:state', update);
      live.close();
      this.state.set('offline');
    };
  }

  /** A proxy may not support upgrades. Use REST until the first snapshot,
   * and again during outages. Discard a fallback overtaken by a push. */
  watch<T>(
    topic: 'timeline' | 'restore' | 'workspace',
    params: Record<string, string>,
    receive: (value: T) => void,
    read: () => Promise<T>,
    delay: number,
  ): () => void {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let generation = 0;
    let stopped = false;
    const fallback = async () => {
      const current = generation;
      try {
        const value = await read();
        if (!stopped && current === generation) receive(value);
      } catch {
        // A temporary read error leaves the last known state in place.
      }
      if (!stopped && current === generation) timer = setTimeout(fallback, delay);
    };
    const disconnected = (event: Event) => {
      if (!['connecting', 'stale', 'offline'].includes((event as CustomEvent).detail)) return;
      if (timer === undefined) timer = setTimeout(fallback, delay);
    };
    document.addEventListener('live:state', disconnected);
    timer = setTimeout(fallback, delay);
    const unsubscribe = window.Live?.sub<T>(topic, params, (value) => {
      generation++;
      clearTimeout(timer);
      timer = undefined;
      // A shared subscription may deliver its cached snapshot synchronously.
      queueMicrotask(() => { if (!stopped) receive(value); });
    });
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener('live:state', disconnected);
      unsubscribe?.();
    };
  }
}
