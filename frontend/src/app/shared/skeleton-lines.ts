import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/** Widths that read as text: a ragged right edge, never two the same in a row. */
const WIDTHS = [92, 76, 84, 58, 88, 70, 64];

/**
 * Fake lines of text standing in for content that is still loading.
 *
 * It takes the place of the real text inside the real layout, so the page
 * keeps its shape when the data arrives.
 */
@Component({
  selector: 'app-skeleton-lines',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { 'aria-hidden': 'true', class: 'skeleton-lines' },
  template: `
    @for (width of widths(); track $index) {
      <span class="skeleton skeleton-line" data-slot="skeleton" [style.width.%]="width"></span>
    }
  `,
  styles: `
    :host {
      display: block;
    }
  `,
})
export class SkeletonLines {
  /** How many lines. */
  readonly lines = input(3);
  /** Start further along the width pattern, so stacked groups do not repeat. */
  readonly offset = input(0);
  /** Cap every line at this width, in percent. */
  readonly max = input(100);

  protected readonly widths = computed(() =>
    Array.from({ length: this.lines() }, (_, i) =>
      Math.min(this.max(), WIDTHS[(i + this.offset()) % WIDTHS.length]),
    ),
  );
}
