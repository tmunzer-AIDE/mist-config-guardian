import { TestBed } from '@angular/core/testing';

import { THEME_STORAGE_KEY, ThemeService } from './theme.service';

describe('ThemeService', () => {
  let listeners: ((event: { matches: boolean }) => void)[];
  let systemLight: boolean;

  beforeEach(() => {
    localStorage.clear();
    listeners = [];
    systemLight = false;
    window.matchMedia = ((query: string) => ({
      media: query,
      get matches() {
        return systemLight;
      },
      addEventListener: (_: string, listener: (event: { matches: boolean }) => void) => listeners.push(listener),
      removeEventListener: () => undefined,
    })) as unknown as typeof window.matchMedia;
    TestBed.resetTestingModule();
  });

  afterEach(() => {
    localStorage.clear();
    delete document.documentElement.dataset['theme'];
    delete document.documentElement.dataset['themePreference'];
  });

  it('follows the system appearance until a theme is chosen', () => {
    systemLight = true;
    const theme = TestBed.inject(ThemeService);

    expect(theme.preference()).toBe('system');
    expect(document.documentElement.dataset['theme']).toBe('light');
    expect(document.documentElement.dataset['themePreference']).toBe('system');

    systemLight = false;
    listeners.forEach((listener) => listener({ matches: false }));
    expect(document.documentElement.dataset['theme']).toBe('dark');
  });

  it('applies a chosen theme at once, keeps it over the system, and remembers it', () => {
    const theme = TestBed.inject(ThemeService);

    theme.set('light');
    expect(document.documentElement.dataset['theme']).toBe('light');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');

    // A device appearance change does not override an explicit choice.
    listeners.forEach((listener) => listener({ matches: false }));
    expect(document.documentElement.dataset['theme']).toBe('light');
  });

  it('forgets the stored choice when System is chosen again', () => {
    localStorage.setItem(THEME_STORAGE_KEY, 'dark');
    const theme = TestBed.inject(ThemeService);
    expect(theme.preference()).toBe('dark');

    theme.set('system');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBeNull();
    expect(theme.preference()).toBe('system');
  });

  it('ignores an unknown stored value', () => {
    localStorage.setItem(THEME_STORAGE_KEY, 'auto');
    expect(TestBed.inject(ThemeService).preference()).toBe('system');
  });
});
