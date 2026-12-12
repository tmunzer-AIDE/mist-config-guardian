import { TestBed } from '@angular/core/testing';

import { LEGACY_THEME_STORAGE_KEY, THEME_STORAGE_KEY, ThemeService } from './theme.service';

describe('ThemeService', () => {
  const root = document.documentElement;

  beforeEach(() => {
    localStorage.clear();
    root.removeAttribute('data-app-theme');
    TestBed.resetTestingModule();
  });

  afterEach(() => {
    localStorage.clear();
    root.removeAttribute('data-app-theme');
  });

  it('leaves the appearance to the device until a theme is chosen', () => {
    const theme = TestBed.inject(ThemeService);
    expect(theme.preference()).toBe('system');
    expect(root.hasAttribute('data-app-theme')).toBe(false);
  });

  it('applies a chosen theme at once and remembers it under the shared key', () => {
    const theme = TestBed.inject(ThemeService);
    theme.set('light');
    expect(root.getAttribute('data-app-theme')).toBe('light');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
  });

  it('returns to the device setting when System is chosen again', () => {
    localStorage.setItem(THEME_STORAGE_KEY, 'dark');
    const theme = TestBed.inject(ThemeService);
    expect(theme.preference()).toBe('dark');
    expect(root.getAttribute('data-app-theme')).toBe('dark');

    theme.set('system');
    expect(root.hasAttribute('data-app-theme')).toBe(false);
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('system');
  });

  it('copies a choice saved before the rewrite once', () => {
    localStorage.setItem(LEGACY_THEME_STORAGE_KEY, 'light');
    const theme = TestBed.inject(ThemeService);
    expect(theme.preference()).toBe('light');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
    expect(localStorage.getItem(LEGACY_THEME_STORAGE_KEY)).toBeNull();
  });
});
