import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/** Instrument's skeleton widths, in the order `Kit.skeleton` uses them. */
const WIDTHS = ['w60', 'w80', 'w40', 'w25'];

/**
 * Fake lines standing in for content that is still loading: `Kit.skeleton`
 * markup. Put it where the real content goes, so the page keeps its shape
 * when the data arrives.
 */
@Component({
  selector: 'app-skeleton-lines',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'stack', 'aria-busy': 'true', 'aria-label': 'Loading' },
  template: `
    @for (width of widths(); track $index) {
      <span [class]="'skel ' + width" data-slot="skeleton"></span>
    }
  `,
})
export class SkeletonLines {
  /** How many lines. */
  readonly lines = input(3);
  /** Start further along the width pattern, so stacked groups do not repeat. */
  readonly offset = input(0);

  protected readonly widths = computed(() =>
    Array.from({ length: this.lines() }, (_, i) => WIDTHS[(i + this.offset()) % WIDTHS.length]),
  );
}
