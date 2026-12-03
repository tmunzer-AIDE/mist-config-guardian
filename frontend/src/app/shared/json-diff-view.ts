import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';

import { foldJsonDiff, jsonDiffLines, JsonDiffLine, JsonDiffRow } from './json-diff';

/**
 * Two versions of a configuration as one colored JSON document: removed lines
 * in red, added lines in green, and long unchanged stretches folded away. Every
 * change is shown, and each one sits inside the object it belongs to.
 */
@Component({
  selector: 'app-json-diff-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="row spread json-diff-head">
      <span class="row legend small">
        <span class="legend-removed">− {{ beforeLabel() }}</span>
        <span class="legend-added">+ {{ afterLabel() }}</span>
      </span>
      <span class="row">
        <span class="small muted">{{ summary() }}</span>
        @if (foldable()) {
          <button class="text-button link-more" type="button" (click)="whole.set(!whole())">
            {{ whole() ? 'Only the changes' : 'Whole document' }}
          </button>
        }
      </span>
    </div>
    <div class="json-diff" role="region" [attr.aria-label]="summary()" tabindex="0">
      @for (row of rows(); track $index) {
        @if (row.fold) {
          <button class="json-fold" type="button" (click)="open(row.start)">
            {{ row.count }} unchanged lines
          </button>
        } @else {
          <div class="json-line" [class]="'json-' + row.kind">
            <span class="json-sign" aria-hidden="true">{{ sign[row.kind] }}</span>
            <span class="json-text" [style.padding-left.ch]="row.depth * 2"
              ><span class="visually-hidden">{{ spoken[row.kind] }}</span
              >{{ row.text }}</span
            >
          </div>
        }
      }
    </div>
  `,
  styles: `
    :host {
      display: block;
    }
    /* In a pane of fixed height: the document takes what is left and scrolls. */
    :host(.fill) {
      display: flex;
      flex-direction: column;
      min-height: 0;
      flex: 1 1 auto;
    }
    :host(.fill) .json-diff {
      flex: 1 1 auto;
      min-height: 0;
      max-height: none;
    }
    .json-diff-head {
      margin-bottom: 8px;
      gap: 12px;
    }
    .legend {
      gap: 12px;
    }
    .legend-removed {
      color: var(--red);
      font-weight: 600;
    }
    .legend-added {
      color: var(--green);
      font-weight: 600;
    }
    .json-diff {
      overflow: auto;
      max-height: min(70vh, 900px);
      border: 1px solid var(--line2);
      border-radius: 10px;
      background: var(--surface);
      font: 12.5px/1.55 var(--mono);
      padding: 6px 0;
    }
    .json-line {
      display: flex;
      min-width: max-content;
      padding-right: 16px;
    }
    .json-sign {
      flex: 0 0 2.5ch;
      text-align: center;
      user-select: none;
      color: var(--muted);
    }
    .json-text {
      white-space: pre;
    }
    .json-added {
      background: color-mix(in srgb, var(--green) 26%, transparent);
    }
    .json-added .json-sign {
      color: var(--green);
    }
    .json-removed {
      background: color-mix(in srgb, var(--red) 18%, transparent);
    }
    .json-removed .json-sign {
      color: var(--red);
    }
    .json-fold {
      display: block;
      width: 100%;
      margin: 2px 0;
      padding: 2px 0 2px 2.5ch;
      border: 0;
      border-block: 1px dashed var(--line2);
      background: color-mix(in srgb, var(--ink2) 6%, transparent);
      color: var(--muted);
      font: inherit;
      text-align: left;
      cursor: pointer;
    }
    .json-fold:hover {
      color: var(--ink);
    }
    .visually-hidden {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip: rect(0 0 0 0);
      white-space: nowrap;
    }
  `,
})
export class JsonDiffView {
  /** The earlier document; undefined when the object did not exist yet. */
  readonly before = input<unknown>(undefined);
  /** The later document; undefined when the object was deleted. */
  readonly after = input<unknown>(undefined);
  readonly beforeLabel = input('Before');
  readonly afterLabel = input('After');

  protected readonly whole = signal(false);
  private readonly opened = signal<ReadonlySet<number>>(new Set());

  protected readonly sign: Record<JsonDiffLine['kind'], string> = {
    same: '',
    added: '+',
    removed: '−',
  };
  protected readonly spoken: Record<JsonDiffLine['kind'], string> = {
    same: '',
    added: 'Added: ',
    removed: 'Removed: ',
  };

  readonly lines = computed(() => jsonDiffLines(this.before(), this.after()));

  private readonly folded = computed(() => foldJsonDiff(this.lines()));

  protected readonly foldable = computed(() => this.folded().some((row) => row.fold));

  protected readonly rows = computed<JsonDiffRow[]>(() => {
    const lines = this.lines();
    if (this.whole()) return lines.map((line, index) => ({ ...line, index }));
    const opened = this.opened();
    return this.folded().flatMap((row) =>
      row.fold && opened.has(row.start)
        ? lines.slice(row.start, row.start + row.count).map((line, k) => ({
            ...line,
            index: row.start + k,
          }))
        : [row],
    );
  });

  protected readonly summary = computed(() => {
    const lines = this.lines();
    const added = lines.filter((l) => l.kind === 'added').length;
    const removed = lines.filter((l) => l.kind === 'removed').length;
    if (!added && !removed) return 'The two versions are identical';
    const parts: string[] = [];
    if (removed) parts.push(`${removed} ${removed === 1 ? 'line' : 'lines'} removed`);
    if (added) parts.push(`${added} ${added === 1 ? 'line' : 'lines'} added`);
    return parts.join(', ');
  });

  protected open(start: number): void {
    this.opened.update((set) => new Set([...set, start]));
  }
}
