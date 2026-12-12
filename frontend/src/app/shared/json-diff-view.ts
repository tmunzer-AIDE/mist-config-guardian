import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';

import { foldJsonDiff, jsonDiffLines, JsonDiffLine, JsonDiffRow } from './json-diff';

/**
 * Two versions of a configuration as one JSON document: removed lines struck
 * and dimmed, added lines marked in the link colour, and long unchanged stretches folded away. Every
 * change is shown, and each one sits inside the object it belongs to.
 */
@Component({
  selector: 'app-json-diff-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="row between">
      <span class="row cap" data-legend>
        <span>− {{ beforeLabel() }}</span>
        <span>+ {{ afterLabel() }}</span>
      </span>
      <span class="row">
        <span class="cap">{{ summary() }}</span>
        @if (foldable()) {
          <button class="linkbtn" type="button" (click)="whole.set(!whole())">
            {{ whole() ? 'Only the changes' : 'Whole document' }}
          </button>
        }
      </span>
    </div>
    <div class="well" data-doc role="region" [attr.aria-label]="summary()" tabindex="0">
      @for (row of rows(); track $index) {
        @if (row.fold) {
          <button class="linkbtn" data-fold type="button" (click)="open(row.start)">
            {{ row.count }} unchanged lines
          </button>
        } @else {
          <div data-line [attr.data-kind]="row.kind">
            <span data-sign aria-hidden="true">{{ sign[row.kind] }}</span>
            @switch (row.kind) {
              @case ('added') {
                <ins [style.padding-left.ch]="row.depth * 2"
                  ><span class="sr">{{ spoken[row.kind] }}</span>{{ row.text }}</ins
                >
              }
              @case ('removed') {
                <del [style.padding-left.ch]="row.depth * 2"
                  ><span class="sr">{{ spoken[row.kind] }}</span>{{ row.text }}</del
                >
              }
              @default {
                <span [style.padding-left.ch]="row.depth * 2">{{ row.text }}</span>
              }
            }
          </div>
        }
      }
    </div>
  `,
  host: { class: 'stack' },
  // Layout of a line-by-line document; colours are Instrument tokens (ink, link, tint).
  styles: `
    :host(.fill) {
      min-height: 0;
      flex: 1 1 auto;
    }
    :host(.fill) [data-doc] {
      flex: 1 1 auto;
      min-height: 0;
      max-height: none;
    }
    ins {
      color: var(--link);
      font-weight: 600;
      text-decoration: none;
    }
    del {
      color: var(--dim);
    }
    [data-doc] {
      overflow: auto;
      max-height: min(70vh, 900px);
      padding: 6px 0;
      font: 12px/1.6 var(--mono);
    }
    [data-line] {
      display: flex;
      min-width: max-content;
      padding-right: 16px;
      white-space: pre;
    }
    [data-line][data-kind='added'] {
      background: var(--tint);
    }
    [data-sign] {
      flex: 0 0 2.5ch;
      text-align: center;
      user-select: none;
      color: var(--muted);
    }
    [data-fold] {
      display: block;
      width: 100%;
      padding: 2px 0 2px 2.5ch;
      text-align: left;
      font: inherit;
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
