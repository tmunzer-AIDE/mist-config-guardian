import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';

import { ConfigurationDiff, DiffEntry } from '../features/history/diff.model';

const KIND_LABELS: Record<string, string> = {
  ADDED: 'Added',
  REMOVED: 'Removed',
  MODIFIED: 'Changed',
  CHANGED: 'Changed',
};

/** The settings two versions disagree on, one row each with both values side by side. */
@Component({
  selector: 'app-field-diff-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (!entries().length) {
      <p class="ink2">{{ diff().summary }}</p>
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
            <span class="small muted">{{ beforeLabel() }}</span>
            <pre>{{ value(entry.before) }}</pre>
          </div>
          <div class="diff-after">
            <span class="small muted">{{ afterLabel() }}</span>
            <pre>{{ value(entry.after) }}</pre>
          </div>
        </div>
      </div>
    }
    @if (entries().length > limit()) {
      <button class="btn btn-sm btn-ghost more" type="button" (click)="expanded.set(!expanded())">
        {{ expanded() ? 'Show fewer settings' : 'Show all ' + entries().length + ' settings' }}
      </button>
    }
    @if (diff().truncated) {
      <p class="small muted">
        This comparison is cut short. Open the full comparison to see everything.
      </p>
    }
  `,
  styles: `
    :host {
      display: block;
    }
    .field-diff pre {
      margin: 0;
      padding: 0;
      border: 0;
      background: none;
      color: inherit;
      font: 600 13px/1.45 var(--font);
      white-space: pre-wrap;
      overflow-wrap: anywhere;
    }
    .more {
      margin-top: 10px;
    }
  `,
})
export class FieldDiffList {
  readonly diff = input.required<ConfigurationDiff>();
  readonly beforeLabel = input('Before');
  readonly afterLabel = input('After');
  /** Rows shown before "Show all". */
  readonly limit = input(8);

  protected readonly expanded = signal(false);

  readonly entries = computed<DiffEntry[]>(() => {
    const diff = this.diff();
    return diff.mode === 'chips'
      ? diff.entries
      : diff.sections.flatMap((section) => section.entries);
  });
  protected readonly visibleEntries = computed(() =>
    this.expanded() ? this.entries() : this.entries().slice(0, this.limit()),
  );
  protected readonly value = (value: string | null) =>
    value === null ? 'Not set' : value === '' ? '(empty string)' : value;
  protected readonly kindLabel = (entry: DiffEntry) =>
    entry.reordered ? 'Order changed' : (KIND_LABELS[entry.kind] ?? entry.kind);
}
