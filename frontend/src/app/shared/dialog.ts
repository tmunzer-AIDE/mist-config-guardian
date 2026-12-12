import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  input,
  output,
  viewChild,
} from '@angular/core';

import { UiIcon } from './ui-icon';

let next = 0;

/**
 * Instrument's dialog (`dialog.dlg`) or side sheet (`dialog.sheet`) for
 * Angular-owned content, with the same frame `Kit.dialog.open` draws: a header
 * with the title and a close button, a scrolling body and an optional footer
 * (`<div dialog-foot>`). Esc, the close button and the backdrop close it, and
 * focus goes back to the control that opened it.
 */
@Component({
  selector: 'app-dialog',
  imports: [UiIcon],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `
    <dialog
      #dialog
      [class]="sheet() ? 'sheet' : 'dlg'"
      [attr.aria-labelledby]="id + '-title'"
      (cancel)="onCancel($event)"
      (click)="onBackdrop($event)"
      (close)="onClosed()"
    >
      <div class="inner">
        <div class="dhd">
          <div class="stack" style="--g: 4px">
            <h2 [id]="id + '-title'">{{ title() }}</h2>
            <ng-content select="[dialog-lead]" />
          </div>
          <button
            type="button"
            class="iconbtn"
            [attr.aria-label]="closeLabel() || 'Close'"
            [disabled]="locked()"
            (click)="dismiss()"
          >
            <svg uiIcon="close" width="14" height="14"></svg>
          </button>
        </div>
        <div class="dbd"><ng-content /></div>
        <ng-content select="[dialog-foot]" />
      </div>
    </dialog>
  `,
})
export class Dialog {
  readonly title = input.required<string>();
  readonly sheet = input(false);
  readonly closeLabel = input('');
  /** While true (work in flight), Esc, the backdrop and the close button do nothing. */
  readonly locked = input(false);
  /** The person dismissed it: Esc, the close button or the backdrop. */
  readonly dismissed = output<void>();
  /** It closed, for any reason. */
  readonly closed = output<void>();

  protected readonly id = `app-dlg-${++next}`;
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  private opener: HTMLElement | null = null;

  get isOpen(): boolean {
    return this.dialog().nativeElement.open;
  }

  open(): void {
    const dialog = this.dialog().nativeElement;
    if (dialog.open) return;
    this.opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    dialog.showModal();
  }

  close(): void {
    const dialog = this.dialog().nativeElement;
    if (dialog.open) dialog.close();
  }

  protected dismiss(): void {
    if (this.locked()) return;
    this.dismissed.emit();
    this.close();
  }

  protected onCancel(event: Event): void {
    event.preventDefault();
    this.dismiss();
  }

  protected onBackdrop(event: MouseEvent): void {
    if (event.target === this.dialog().nativeElement) this.dismiss();
  }

  protected onClosed(): void {
    this.closed.emit();
    const opener = this.opener;
    this.opener = null;
    if (opener?.isConnected) opener.focus();
  }
}
