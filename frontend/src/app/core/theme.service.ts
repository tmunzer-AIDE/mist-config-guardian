import { Injectable, signal } from '@angular/core';

/** What the person chose. `system` follows the operating system's appearance. */
export type ThemePreference = 'system' | 'light' | 'dark';

/** Shared with `public/theme-init.js`, which applies the theme before paint. */
export const THEME_STORAGE_KEY = 'config-guardian.theme';

const CHOICES: readonly ThemePreference[] = ['system', 'light', 'dark'];

/**
 * The color theme preference of this browser.
 *
 * The preference is kept in local storage rather than on the account: the
 * theme has to be known before the first paint, before any request can answer,
 * and before sign-in. The root element carries both the preference
 * (`data-theme-preference`) and the theme it resolves to (`data-theme`), which
 * the Homelab stylesheet reads.
 */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  // Absent in some embedded browsers and test environments: treated as dark.
  private readonly media: MediaQueryList | null =
    typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: light)') : null;

  /** The person's choice. */
  readonly preference = signal<ThemePreference>(this.read());
  /** The theme in effect: the choice, or the system's appearance under `system`. */
  readonly theme = signal<'light' | 'dark'>('dark');

  constructor() {
    this.apply();
    // While System is chosen, an appearance change on the device applies at once.
    this.media?.addEventListener('change', () => {
      if (this.preference() === 'system') {
        this.apply();
      }
    });
  }

  /** Choose a theme, apply it now and remember it for this browser. */
  set(preference: ThemePreference): void {
    const value = CHOICES.includes(preference) ? preference : 'system';
    this.preference.set(value);
    this.apply();
    try {
      if (value === 'system') {
        window.localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        window.localStorage.setItem(THEME_STORAGE_KEY, value);
      }
    } catch {
      // Storage can be unavailable; the choice still holds until reload.
    }
  }

  private read(): ThemePreference {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      return saved === 'light' || saved === 'dark' ? saved : 'system';
    } catch {
      return 'system';
    }
  }

  private apply(): void {
    const preference = this.preference();
    const theme = preference === 'system' ? (this.media?.matches ? 'light' : 'dark') : preference;
    this.theme.set(theme);
    const root = document.documentElement;
    root.dataset['themePreference'] = preference;
    root.dataset['theme'] = theme;
  }
}
