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

  // Share the small set of date formats across table rows. A changed account
  // preference invalidates the whole set, including the calendar-day formatter.
  private readonly formatters = computed(() => {
    const { timezone, clock } = this.preference();
    return {
      day: new Intl.DateTimeFormat('en-CA', {
        timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit',
      }),
      formats: new Map<string, Intl.DateTimeFormat>(),
      timeZone: timezone,
      hour12: clock === '12h',
    };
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

  /** "14:05" today, otherwise "27 Nov 14:05": short enough for a timeline's time column. */
  stamp(value: Date | string, now = new Date()): string {
    return this.dayOffset(value, now) === 0
      ? this.time(value)
      : `${this.format(value, { day: 'numeric', month: 'short' })} ${this.time(value)}`;
  }

  /** "Today · Friday 27 November", "Yesterday · …" or "Wednesday 25 November". */
  dayHeading(value: Date | string, now = new Date()): string {
    const long = this.format(value, { weekday: 'long', day: 'numeric', month: 'long' });
    const offset = this.dayOffset(value, now);
    return offset === 0 ? `Today · ${long}` : offset === 1 ? `Yesterday · ${long}` : long;
  }

  /** The calendar day in the account's zone, as `YYYY-MM-DD`, for grouping. */
  dayKey(value: Date | string): string {
    return this.formatters().day.format(new Date(value));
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

  /** `2026-12-24T18:00`: the value a date-and-time field takes, in the account's zone. */
  inputValue(value: Date | string): string {
    const p = wallClock(new Date(value), this.preference().timezone);
    const two = (n: number) => String(n).padStart(2, '0');
    return `${String(p.year).padStart(4, '0')}-${two(p.month)}-${two(p.day)}T${two(p.hour)}:${two(p.minute)}`;
  }

  /** The instant a date-and-time field's value names in the account's zone, or null when it is not one. */
  fromInputValue(text: string): Date | null {
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(text.trim());
    if (!match) return null;
    const [year, month, day, hour, minute] = match.slice(1).map(Number);
    const wanted = Date.UTC(year, month - 1, day, hour, minute);
    if (Number.isNaN(wanted)) return null;
    // The zone's offset depends on the instant, so correct the guess twice: once for the offset, once more for a
    // daylight-saving change between the guess and the answer.
    let guess = wanted;
    for (let round = 0; round < 2; round += 1) {
      const p = wallClock(new Date(guess), this.preference().timezone);
      guess += wanted - Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
    }
    return new Date(guess);
  }

  /** Whole calendar days between `value` and `now` in the account's zone. */
  dayOffset(value: Date | string, now = new Date()): number {
    const day = (key: string) => Date.parse(`${key}T00:00:00Z`);
    return Math.round((day(this.dayKey(now)) - day(this.dayKey(value))) / 86_400_000);
  }

  private format(value: Date | string, options: Intl.DateTimeFormatOptions): string {
    const { formats, timeZone, hour12 } = this.formatters();
    const key = JSON.stringify(options);
    let formatter = formats.get(key);
    if (!formatter) {
      formatter = new Intl.DateTimeFormat('en-GB', { timeZone, hour12, ...options });
      formats.set(key, formatter);
    }
    return formatter.format(new Date(value));
  }
}

/** The calendar date and time an instant reads as in a zone. */
function wallClock(
  value: Date,
  timezone: string,
): { year: number; month: number; day: number; hour: number; minute: number } {
  const parts: Record<string, number> = {};
  for (const part of new Intl.DateTimeFormat('en-CA', {
    timeZone: timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(value)) {
    parts[part.type] = Number(part.value);
  }
  return {
    year: parts['year'],
    month: parts['month'],
    day: parts['day'],
    hour: parts['hour'],
    minute: parts['minute'],
  };
}
