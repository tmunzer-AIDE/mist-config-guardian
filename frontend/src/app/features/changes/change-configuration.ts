import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { ChangedObject } from '../../core/change-group.model';
import { OrganizationContextService } from '../../core/organization-context.service';
import { ConfigurationDiff, DiffEntry } from '../history/diff.model';
import { DiffService } from '../history/diff.service';
import { typeLabel } from '../../shared/change-impact';

const KIND_LABELS: Record<string, string> = {
  ADDED: 'Added',
  REMOVED: 'Removed',
  MODIFIED: 'Changed',
  CHANGED: 'Changed',
};

@Component({
  selector: 'app-change-configuration',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (objects().length) {
      @if (objects().length > 1) {
        <label class="lbl object-picker">
          Object
          <select
            [value]="selected()?.logical_object_id"
            (change)="chosen.set($any($event.target).value)"
          >
            @for (object of objects(); track object.logical_object_id) {
              <option [value]="object.logical_object_id">
                {{ object.object_name }} · {{ object.object_type }}
              </option>
            }
          </select>
        </label>
      }
      @if (selected(); as object) {
        <div class="row spread diff-intro">
          <span>
            <strong>{{ object.object_name }}</strong>
            <span class="muted">
              · {{ typeLabel(object.object_type) }} · {{ object.event }} ·
              {{ version(object.before_version) }} →
              {{ version(object.after_version) }}
              @if (entries().length) {
                · {{ entries().length }}
                {{ entries().length === 1 ? 'setting' : 'settings' }} changed
              }
            </span>
          </span>
          <button class="text-button link-more" type="button" (click)="compare.emit(object)">
            Full comparison
          </button>
        </div>
        @if (busy()) {
          <div class="stack gap-8" role="status" aria-label="Loading the values before and after">
            <div class="skeleton diff-skeleton" data-slot="skeleton"></div>
            <div class="skeleton diff-skeleton" data-slot="skeleton"></div>
          </div>
        } @else if (error()) {
          <div class="alert error-alert" role="alert">
            {{ error() }}
            <button class="btn btn-sm" type="button" (click)="retry.update(increment)">
              Try again
            </button>
          </div>
        } @else if (diff(); as comparison) {
          @if (!entries().length) {
            <p class="ink2">{{ comparison.summary }}</p>
          }
          @for (entry of visibleEntries(); track entry.field) {
            <div class="field-diff">
              <div class="field-diff-name">
                <code>{{ entry.field }}</code>
                <span class="sub">
                  {{ kindLabel(entry) }}
                  @if (entry.secret) {
                    · hidden secret
                  }
                  @if (entry.secret_unknown) {
                    · cannot be compared
                  }
                </span>
                @if (entry.note && !entry.note.startsWith(entry.field)) {
                  <span class="sub">{{ entry.note }}</span>
                }
              </div>
              <div class="diff-grid">
                <div class="diff-before">
                  <span class="small muted">Before</span>
                  <pre>{{ value(entry.before) }}</pre>
                </div>
                <div class="diff-after">
                  <span class="small muted">After</span>
                  <pre>{{ value(entry.after) }}</pre>
                </div>
              </div>
            </div>
          }
          @if (entries().length > 8) {
            <button
              class="btn btn-sm btn-ghost more"
              type="button"
              (click)="expanded.set(!expanded())"
            >
              {{
                expanded() ? 'Show fewer settings' : 'Show all ' + entries().length + ' settings'
              }}
            </button>
          }
          @if (comparison.truncated) {
            <p class="small muted">
              This comparison is cut short. Open the full comparison to see everything.
            </p>
          }
        } @else {
          <p class="ink2">
            {{
              object.before_version_id
                ? 'No version after the change was captured, so the values cannot be compared.'
                : 'No version before the change was captured, so earlier values are unknown.'
            }}
          </p>
          @if (object.changed_fields.length) {
            <div class="row field-tags">
              @for (field of object.changed_fields; track field) {
                <code class="tag">{{ field }}</code>
              }
            </div>
          }
        }
      }
    } @else {
      <p class="ink2">The audit was received, but no configuration version is linked to it yet.</p>
    }
  `,
  styleUrl: './change-configuration.scss',
})
export class ChangeConfiguration {
  readonly objects = input.required<ChangedObject[]>();
  readonly compare = output<ChangedObject>();
  private readonly orgs = inject(OrganizationContextService);
  private readonly api = inject(DiffService);
  protected readonly chosen = signal('');
  protected readonly diff = signal<ConfigurationDiff | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly retry = signal(0);
  protected readonly increment = (n: number) => n + 1;
  protected readonly expanded = signal(false);
  protected readonly selected = computed<ChangedObject | undefined>(
    () => this.objects().find((o) => o.logical_object_id === this.chosen()) ?? this.objects()[0],
  );
  protected readonly entries = computed<DiffEntry[]>(() => {
    const diff = this.diff();
    return diff
      ? diff.mode === 'chips'
        ? diff.entries
        : diff.sections.flatMap((s) => s.entries)
      : [];
  });
  protected readonly visibleEntries = computed(() =>
    this.expanded() ? this.entries() : this.entries().slice(0, 8),
  );
  protected readonly value = (value: string | null) =>
    value === null ? 'Not set' : value === '' ? '(empty string)' : value;
  protected readonly version = (value: number | null) =>
    value === null ? 'not captured' : `version ${value}`;
  protected readonly typeLabel = typeLabel;
  protected readonly kindLabel = (entry: DiffEntry) =>
    entry.reordered ? 'Order changed' : (KIND_LABELS[entry.kind] ?? entry.kind);
  constructor() {
    effect((cleanup) => {
      const org = this.orgs.selected()?.id,
        object = this.selected();
      this.retry();
      let active = true;
      cleanup(() => {
        active = false;
      });
      this.diff.set(null);
      this.error.set('');
      this.expanded.set(false);
      this.busy.set(false);
      if (!org || !object?.before_version_id || !object.after_version_id) return;
      this.busy.set(true);
      void this.api.compare(org, object.before_version_id, object.after_version_id).then(
        (diff) => {
          if (active) {
            this.diff.set(diff);
            this.busy.set(false);
          }
        },
        () => {
          if (active) {
            this.error.set('Configuration values could not be loaded.');
            this.busy.set(false);
          }
        },
      );
    });
  }
}
