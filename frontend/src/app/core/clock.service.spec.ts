import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';

import { AuthService } from './auth.service';
import { ClockService } from './clock.service';

describe('ClockService date-and-time fields', () => {
  const user = signal<{ preferences: { timezone: string; clock: '24h' | '12h' } } | null>(null);
  let clock: ClockService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [{ provide: AuthService, useValue: { user } }],
    });
    clock = TestBed.inject(ClockService);
  });

  function zone(timezone: string): void {
    user.set({ preferences: { timezone, clock: '24h' } });
  }

  it('writes and reads a field in UTC', () => {
    zone('UTC');
    expect(clock.inputValue('2026-12-24T18:00:00Z')).toBe('2026-12-24T18:00');
    expect(clock.fromInputValue('2026-12-24T18:00')?.toISOString()).toBe(
      '2026-12-24T18:00:00.000Z',
    );
  });

  it('writes and reads a field in the account zone, in winter and in summer', () => {
    zone('Europe/Paris');
    expect(clock.inputValue('2026-12-24T18:00:00Z')).toBe('2026-12-24T19:00');
    expect(clock.fromInputValue('2026-12-24T19:00')?.toISOString()).toBe(
      '2026-12-24T18:00:00.000Z',
    );
    expect(clock.inputValue('2026-07-14T08:30:00Z')).toBe('2026-07-14T10:30');
    expect(clock.fromInputValue('2026-07-14T10:30')?.toISOString()).toBe(
      '2026-07-14T08:30:00.000Z',
    );
  });

  it('reads a time just after a daylight-saving change', () => {
    zone('America/New_York');
    // Clocks went back at 06:00 UTC on 1 November 2026.
    expect(clock.fromInputValue('2026-11-01T03:00')?.toISOString()).toBe(
      '2026-11-01T08:00:00.000Z',
    );
    expect(clock.fromInputValue('2026-10-31T23:00')?.toISOString()).toBe(
      '2026-11-01T03:00:00.000Z',
    );
  });

  it('answers null for a field that holds no date and time', () => {
    zone('UTC');
    expect(clock.fromInputValue('')).toBeNull();
    expect(clock.fromInputValue('tomorrow')).toBeNull();
  });

  it('rebuilds table formats when the account changes its zone or clock', () => {
    const instant = '2026-12-24T23:15:00Z';
    zone('UTC');
    expect(clock.dayKey(instant)).toBe('2026-12-24');
    expect(clock.time(instant)).toBe('23:15');
    zone('Europe/Paris');
    expect(clock.dayKey(instant)).toBe('2026-12-25');
    expect(clock.time(instant)).toBe('00:15');
    user.set({ preferences: { timezone: 'Europe/Paris', clock: '12h' } });
    expect(clock.time(instant)).toMatch(/12:15/i);
  });
});
