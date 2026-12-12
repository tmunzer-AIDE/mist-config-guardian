import { Injectable, signal } from '@angular/core';

/** What the person chose. `system` follows the operating system's appearance. */
export type ThemePreference = 'system' | 'light' | 'dark';

/**
 * Shared with `public/theme-init.js` and `Kit.theme`, which read
 * `<data-app>-theme`: one stored value, `light` or `dark`; anything else is System.
 */
export const THEME_STORAGE_KEY = 'config-guardian-theme';
/** Where versions before the Instrument rewrite kept the choice. */
export const LEGACY_THEME_STORAGE_KEY = 'config-guardian.theme';

const CHOICES: readonly ThemePreference[] = ['system', 'light', 'dark'];

/**
 * The appearance preference of this browser.
 *
 * Kept in local storage rather than on the account: the theme has to be known
 * before the first paint, before any request can answer, and before sign-in.
 * Light or Dark sets `data-app-theme` on the root; System removes it and the
 * Instrument stylesheet follows the device, including live changes.
 */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  /** The person's choice. */
  readonly preference = signal<ThemePreference>(this.read());

  constructor() {
    this.apply();
  }

  /** Choose a theme, apply it now and remember it for this browser. */
  set(preference: ThemePreference): void {
    const value = CHOICES.includes(preference) ? preference : 'system';
    this.preference.set(value);
    this.apply();
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, value);
    } catch {
      // Storage can be unavailable; the choice still holds until reload.
    }
  }

  private read(): ThemePreference {
    try {
      let saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === null) {
        // Copy the choice made before the rewrite once, then forget the old key.
        const legacy = window.localStorage.getItem(LEGACY_THEME_STORAGE_KEY);
        window.localStorage.removeItem(LEGACY_THEME_STORAGE_KEY);
        if (legacy === 'light' || legacy === 'dark') {
          window.localStorage.setItem(THEME_STORAGE_KEY, legacy);
          saved = legacy;
        }
      }
      return saved === 'light' || saved === 'dark' ? saved : 'system';
    } catch {
      return 'system';
    }
  }

  private apply(): void {
    const preference = this.preference();
    const root = document.documentElement;
    if (preference === 'system') {
      root.removeAttribute('data-app-theme');
    } else {
      root.setAttribute('data-app-theme', preference);
    }
  }
}
