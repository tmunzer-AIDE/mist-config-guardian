import { ApplicationRef } from '@angular/core';
import { TestBed } from '@angular/core/testing';

import { PageHeadService } from './page-head';

/** The title a page handed to the top bar. */
export function pageTitle(): string {
  return TestBed.inject(PageHeadService).title();
}

/** The qualifier a page handed to the top bar. */
export function pageSub(): string {
  return TestBed.inject(PageHeadService).sub();
}

/**
 * Renders the page-wide controls a page handed to the top bar, as the shell
 * would, and returns the one whose text is `label` (or null).
 */
export function pageAction(label: string): HTMLElement | null {
  const template = TestBed.inject(PageHeadService).actions();
  if (!template) return null;
  const view = template.createEmbeddedView(null);
  TestBed.inject(ApplicationRef).attachView(view);
  view.detectChanges();
  const host = document.createElement('div');
  host.append(...(view.rootNodes as Node[]));
  return (
    Array.from(host.querySelectorAll<HTMLElement>('button, a')).find(
      (node) => (node.textContent ?? '').replace(/\s+/g, ' ').trim() === label,
    ) ?? null
  );
}
