import { Directive, ElementRef, effect, inject, input } from '@angular/core';

import { pluralType } from '../features/overview/overview-insights';

/**
 * The parts of the shipped `kit.js` (window.Kit) Angular calls. Kit builders
 * return markup strings that escape what they are given.
 */
export interface KitApi {
  entities: {
    define(kind: string, list: { key: string; label: string }[]): unknown;
    slot(key: string): string;
    label(key: string): string;
    legend(keys?: string[] | null, failed?: string): string;
  };
  lanes(c: {
    rows: { entity: string; href?: string; ticks: { x: number; fail?: boolean }[] }[];
    times: string[];
    counts: [string, string];
  }): string;
  bars(c: unknown): string;
  toast(message: string, opts?: { tone?: 'basic' | 'warning' | 'critical' }): void;
  review(r: {
    title: string;
    lead?: string;
    facts?: [string, string][];
    changes?: [string, string, string][];
    steps?: string[];
    impact?: string;
    rollback?: string;
    confirm: string;
    dismiss?: string;
    danger?: boolean;
    typeToConfirm?: string;
  }): Promise<boolean>;
  esc(value: string): string;
}

declare global {
  interface Window {
    Kit?: KitApi;
  }
}

/** The shipped Kit, when the page loaded it (not under unit tests). */
export function kit(): KitApi | null {
  return typeof window !== 'undefined' ? (window.Kit ?? null) : null;
}

/**
 * Guardian's one coloured kind of entity is the Mist object type (decided
 * 2026-12-12). The order is the slot assignment: the six types people change
 * most get s1 to s6 and keep them on every page; every other type, and the
 * "Other" lane, is grey. Never reorder: it would recolour them everywhere.
 */
export const OBJECT_TYPE_KIND = 'object type';
const COLOURED_TYPES = [
  'wlans',
  'networktemplates',
  'devices',
  'setting',
  'rftemplates',
  'gatewaytemplates',
];
const OTHER_TYPES = [
  'templates',
  'sitetemplates',
  'sites',
  'sitegroups',
  'wxrules',
  'wxtags',
  'deviceprofiles',
  'maps',
  'networks',
  'services',
  'servicepolicies',
  'vpns',
  'nactags',
  'nacrules',
  'psks',
  'webhooks',
];
/** The key of the lane or row that gathers the types not shown by name. */
export const OTHER_TYPE = 'other';
const SLOTS = ['s1', 's2', 's3', 's4', 's5', 's6'];

/** The slot of an object type: s1 to s6 for the six coloured types, `so` otherwise. */
export function typeSlot(type: string | null): string {
  const index = type ? COLOURED_TYPES.indexOf(type) : -1;
  return index >= 0 ? SLOTS[index] : 'so';
}

/** Registers the object types with Kit once, so its charts use the same slots. */
export function defineEntities(): void {
  const k = kit();
  if (!k) return;
  try {
    k.entities.define(OBJECT_TYPE_KIND, [
      ...[...COLOURED_TYPES, ...OTHER_TYPES].map((key) => ({ key, label: pluralType(key) })),
      { key: OTHER_TYPE, label: 'Other' },
    ]);
  } catch {
    // Already defined by an earlier bootstrap in the same page (tests, hot reload).
  }
}

/**
 * Puts Kit-built markup into an element. Kit escapes every value it is given,
 * so the markup bypasses Angular's sanitizer, which would strip its SVG and
 * layout styles. Only ever bind Kit builder output here.
 */
@Directive({ selector: '[kitHtml]' })
export class KitHtml {
  readonly kitHtml = input.required<string>();
  private readonly element = inject(ElementRef<HTMLElement>);

  constructor() {
    effect(() => {
      this.element.nativeElement.innerHTML = this.kitHtml();
    });
  }
}
