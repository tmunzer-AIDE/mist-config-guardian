/**
 * Runs before every spec file.
 *
 * Node 25 and later have a Web Storage global of their own. It shadows the
 * `localStorage` and `sessionStorage` jsdom provides, and without
 * `--localstorage-file` its methods are missing, so `localStorage.clear()`
 * throws. Where that is the case, each spec file gets an empty in-memory
 * Storage instead, which is what jsdom would have given it.
 */

class MemoryStorage implements Storage {
  private readonly values = new Map<string, string>();

  get length(): number {
    return this.values.size;
  }

  clear(): void {
    this.values.clear();
  }

  getItem(key: string): string | null {
    return this.values.get(String(key)) ?? null;
  }

  key(index: number): string | null {
    return [...this.values.keys()][index] ?? null;
  }

  removeItem(key: string): void {
    this.values.delete(String(key));
  }

  setItem(key: string, value: string): void {
    this.values.set(String(key), String(value));
  }
}

function usable(name: 'localStorage' | 'sessionStorage'): boolean {
  try {
    const storage = (globalThis as Record<string, unknown>)[name] as Storage | undefined;
    return typeof storage?.clear === 'function' && typeof storage.getItem === 'function';
  } catch {
    return false;
  }
}

for (const name of ['localStorage', 'sessionStorage'] as const) {
  if (!usable(name)) {
    Object.defineProperty(globalThis, name, {
      configurable: true,
      enumerable: true,
      writable: true,
      value: new MemoryStorage(),
    });
  }
}
