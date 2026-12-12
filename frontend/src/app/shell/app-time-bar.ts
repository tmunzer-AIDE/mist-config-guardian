import { Seg } from '../shared/seg';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { TimeContextService, TimeRange } from '../core/time-context.service';
import { TimelineService } from '../core/timeline.service';
import { formatInstant } from '../core/format';

@Component({
  selector: 'app-time-bar',
  imports: [Seg],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'row', style: '--g: 8px', '(document:click)': 'onOutside($event)' },
  templateUrl: './app-time-bar.html',
  // The view-at menu is a form, so it closes on Esc and outside clicks here.
  // (Kit's menus would also close it, but this component owns its events.)
})
export class AppTimeBar {
  protected readonly time = inject(TimeContextService);
  private readonly timeline = inject(TimelineService);
  protected readonly ranges = [
    ['24h', '24 h'],
    ['7d', '7 d'],
    ['30d', '30 d'],
  ] as const;
  protected readonly draft = signal<string | null>(null);
  protected readonly dateError = signal('');
  protected readonly pickerOpen = signal(false);
  protected readonly asOfLabel = computed(() => {
    const asOf = this.time.asOf();
    return asOf ? formatInstant(asOf) : 'Live';
  });
  protected readonly exactValue = computed(
    () => this.draft() ?? (this.time.asOf() ?? new Date()).toISOString().slice(0, 19),
  );
  /** The changes in the window, newest first, to jump to. */
  protected readonly ticks = computed(() => {
    const bounds = this.timeline.bounds() ?? {
      start: this.time.windowStart(),
      end: this.time.windowEnd(),
    };
    return this.timeline
      .markers()
      .filter((m) => new Date(m.at) >= bounds.start && new Date(m.at) <= bounds.end)
      .map((m) => ({ at: m.at, when: formatInstant(new Date(m.at)), label: m.label }))
      .reverse();
  });

  protected setRange(range: string): void {
    this.time.setRange(range as TimeRange);
  }

  protected togglePicker(): void {
    const open = !this.pickerOpen();
    this.pickerOpen.set(open);
    if (open) {
      this.draft.set((this.time.asOf() ?? new Date()).toISOString().slice(0, 19));
      this.dateError.set('');
      setTimeout(() => {
        if (this.pickerOpen()) document.getElementById('view-at-time')?.focus();
      });
    }
  }

  protected closePicker(event?: Event): void {
    event?.stopPropagation();
    this.pickerOpen.set(false);
    document.getElementById('view-at-button')?.focus();
  }

  protected onOutside(event: MouseEvent): void {
    if (this.pickerOpen() && !(event.target as Element).closest?.('#view-at')) {
      this.pickerOpen.set(false);
    }
  }

  protected jumpToChange(event: Event): void {
    const input = event.target as HTMLSelectElement;
    if (input.value) this.select(new Date(input.value));
    input.value = '';
  }

  private select(value: Date): void {
    this.time.setAsOf(value);
    this.draft.set(null);
    this.dateError.set('');
  }

  protected live(): void {
    this.time.returnToNow();
    this.draft.set(null);
    this.dateError.set('');
  }

  protected apply(event: Event): void {
    event.preventDefault();
    const value = new Date(this.exactValue() + 'Z');
    if (!Number.isFinite(value.getTime()) || value > new Date()) {
      this.dateError.set('Choose a valid time in the past, in UTC.');
      return;
    }
    this.select(value);
    this.closePicker();
  }
}
