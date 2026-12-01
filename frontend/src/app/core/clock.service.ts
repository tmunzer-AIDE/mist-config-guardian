import { computed, inject, Injectable } from '@angular/core';

import { AuthService } from './auth.service';
import { ClockPreference } from './format';

/**
 * Dates and times in the signed-in account's own time zone and clock, worded
 * for people: "14:05", "Today · Friday 27 November", "Fri 27 Nov 2026, 14:05:03".
 */
@Injectable({ providedIn: 'root' })
export class ClockService {
  private readonly auth = inject(AuthService);

  readonly preference = computed<ClockPreference>(() => {
    const preferences = this.auth.user()?.preferences;
    return { timezone: preferences?.timezone || 'UTC', clock: preferences?.clock ?? '24h' };
  });

  /** "Times in UTC" or "Times in Europe/Paris", for a table or chart caption. */
  readonly zoneNote = computed(() => `Times in ${this.preference().timezone.replace(/_/g, ' ')}`);

  time(value: Date | string, seconds = false): string {
    return this.format(value, {
      hour: '2-digit',
      minute: '2-digit',
      ...(seconds ? { second: '2-digit' } : {}),
    });
  }

  /** "Fri 27 Nov 2026, 14:05:03". */
  dateTime(value: Date | string): string {
    const date = this.format(value, {
      weekday: 'short',
      day: 'numeric',
      month: 'short',
      year: 'numeric',
    });
    return `${date}, ${this.time(value, true)}`;
  }

  /** "today at 14:05", "yesterday at 09:12" or "27 Nov at 14:05". */
  when(value: Date | string, now = new Date()): string {
    const offset = this.dayOffset(value, now);
    const day =
      offset === 0
        ? 'today'
        : offset === 1
          ? 'yesterday'
          : this.format(value, { day: 'numeric', month: 'short' });
    return `${day} at ${this.time(value)}`;
  }

  /** "Today · Friday 27 November", "Yesterday · …" or "Wednesday 25 November". */
  dayHeading(value: Date | string, now = new Date()): string {
    const long = this.format(value, { weekday: 'long', day: 'numeric', month: 'long' });
    const offset = this.dayOffset(value, now);
    return offset === 0 ? `Today · ${long}` : offset === 1 ? `Yesterday · ${long}` : long;
  }

  /** The calendar day in the account's zone, as `YYYY-MM-DD`, for grouping. */
  dayKey(value: Date | string): string {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: this.preference().timezone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(new Date(value));
    return parts;
  }

  /** "29 Nov", or "29 Nov 2025" in another year. */
  date(value: Date | string, now = new Date()): string {
    const year = (day: Date | string) => this.format(day, { year: 'numeric' });
    return this.format(value, {
      day: 'numeric',
      month: 'short',
      ...(year(value) === year(now) ? {} : { year: 'numeric' }),
    });
  }

  /** "Sat 21" for a chart axis, or "Today". */
  shortDay(value: Date | string, now = new Date()): string {
    return this.dayOffset(value, now) === 0
      ? 'Today'
      : this.format(value, { weekday: 'short', day: 'numeric' });
  }

  /** Whole calendar days between `value` and `now` in the account's zone. */
  dayOffset(value: Date | string, now = new Date()): number {
    const day = (key: string) => Date.parse(`${key}T00:00:00Z`);
    return Math.round((day(this.dayKey(now)) - day(this.dayKey(value))) / 86_400_000);
  }

  private format(value: Date | string, options: Intl.DateTimeFormatOptions): string {
    const { timezone, clock } = this.preference();
    return new Intl.DateTimeFormat('en-GB', {
      timeZone: timezone,
      hour12: clock === '12h',
      ...options,
    }).format(new Date(value));
  }
}
