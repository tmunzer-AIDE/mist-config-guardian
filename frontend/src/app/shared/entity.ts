import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

import { typeSlot } from '../core/instrument';
import { pluralType } from '../features/overview/overview-insights';

/**
 * An object type with its colour key, as `Kit.entities.name` draws it. The
 * text stays ink; the key square carries the identity.
 */
@Component({
  selector: 'app-entity',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `<span class="ent" [class.strong]="strong()"><i [class]="'key bg-' + slot()"></i>{{ label() || name() }}</span>`,
})
export class Entity {
  /** The object type key, such as `wlans`; null for "Other". */
  readonly type = input.required<string | null>();
  /** Text to show instead of the type's plural name. */
  readonly label = input('');
  readonly strong = input(false);
  protected readonly slot = computed(() => typeSlot(this.type()));
  protected readonly name = computed(() => {
    const type = this.type();
    return type ? pluralType(type) : 'Other';
  });
}
