import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';

/**
 * Two to five mutually exclusive views or values: `Kit.seg` markup, driven by
 * Angular. `neutral` is for settings, where the choice is not an action.
 */
@Component({
  selector: 'app-seg',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `
    <div class="seg" [class.neutral]="neutral()" role="group" [attr.aria-label]="label()">
      @for (option of options(); track option[0]) {
        <button
          type="button"
          [id]="idPrefix() + option[0]"
          [attr.aria-pressed]="option[0] === value()"
          [disabled]="disabled()"
          (click)="option[0] !== value() && changed.emit(option[0])"
        >
          {{ option[1] }}
        </button>
      }
    </div>
  `,
})
export class Seg {
  readonly label = input.required<string>();
  /** `[value, label]` pairs. */
  readonly options = input.required<readonly (readonly [string, string])[]>();
  readonly value = input<string | null>(null);
  readonly neutral = input(false);
  readonly disabled = input(false);
  readonly changed = output<string>();
  protected readonly idPrefix = () => 'seg-' + this.label().replace(/\W+/g, '-') + '-';
}
