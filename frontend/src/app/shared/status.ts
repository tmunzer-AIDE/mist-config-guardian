import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { StatusKind } from '../core/tone';

export type { StatusKind } from '../core/tone';
export { TONE_PILL as TONE_KIND } from '../core/tone';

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
  readonly kind = input<StatusKind | string | null>(null);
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
  readonly kind = input.required<StatusKind | string>();
  readonly strong = input(false);
}
