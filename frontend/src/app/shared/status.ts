import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { Tone } from '../core/tone';

/**
 * Instrument status kinds. Each has a shape as well as a colour: good square,
 * warn diamond, bad filled circle, run accent circle, off hollow.
 */
export type StatusKind = 'good' | 'warn' | 'bad' | 'run' | 'off';

/** The kind each semantic tone of the app shows as. */
export const TONE_KIND: Record<Tone, StatusKind> = {
  ok: 'good',
  warn: 'warn',
  crit: 'bad',
  info: 'run',
  none: 'off',
};

/**
 * A state heading a record or a queue row: `Kit.pill` markup. Without a kind
 * it is a neutral tag (`Kit.tag`).
 */
@Component({
  selector: 'app-pill',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `<span [class]="cls()"
    >@if (mark()) {<i [class]="'mk ' + kind()"></i>}{{ label() }}</span
  >`,
})
export class Pill {
  readonly label = input.required<string>();
  readonly kind = input<StatusKind | null>(null);
  protected readonly cls = computed(() => (this.kind() ? `pill ${this.kind()}` : 'pill plain'));
  protected readonly mark = computed(() => !!this.kind() && this.kind() !== 'run');
}

/** An inline state with its mark and word, for tables and tiles: `Kit.state` markup. */
@Component({
  selector: 'app-state',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `<span class="state" [class.strong]="strong()"><i [class]="'mk ' + kind()"></i>{{ label() }}</span>`,
})
export class State {
  readonly label = input.required<string>();
  readonly kind = input.required<StatusKind>();
  readonly strong = input(false);
}
