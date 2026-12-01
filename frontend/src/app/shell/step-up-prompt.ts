import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  effect,
  inject,
  signal,
  untracked,
  viewChild,
} from '@angular/core';

import { StepUpService } from '../core/step-up.service';

/**
 * The authenticator code a sensitive action asks for when the last one has
 * aged out. Mounted in the shell because the request it unblocks can come from
 * any page, and the interceptor that raises it has no view of its own.
 *
 * It is a native modal dialog so that it opens above another one, such as the
 * restore dialog whose preparing and running ask for it.
 */
@Component({
  selector: 'app-step-up-prompt',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <dialog #dialog class="dialog small" aria-labelledby="step-up-title" (cancel)="cancel($event)">
      <form class="contents" (submit)="$event.preventDefault(); submit()">
        <div class="dialog-head">
          <h2 class="dialog-title" id="step-up-title">Confirm it is still you</h2>
          <p class="small muted">
            This action needs a recent authenticator code. Enter the current one, or a recovery code
            if you cannot reach your authenticator.
          </p>
        </div>
        <div class="dialog-body">
          <label class="lbl">
            Authenticator code
            <input
              #codeInput
              id="step-up-code"
              class="code-input"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              [value]="code()"
              (input)="setCode($event)"
            />
          </label>
          @if (stepUp.error(); as message) {
            <p class="notice failed" role="alert">
              <span>{{ message }}</span>
            </p>
          }
        </div>
        <div class="dialog-foot">
          <div class="actions">
            <button class="btn" type="button" (click)="dismiss()">Cancel</button>
            <button class="btn btn-primary" type="submit" [disabled]="!code() || stepUp.busy()">
              {{ stepUp.busy() ? 'Confirming…' : 'Confirm' }}
            </button>
          </div>
        </div>
      </form>
    </dialog>
  `,
  styles: `
    .contents {
      display: contents;
    }
    .code-input {
      font-variant-numeric: tabular-nums;
      letter-spacing: 0.18em;
    }
  `,
})
export class StepUpPrompt {
  protected readonly stepUp = inject(StepUpService);
  protected readonly code = signal('');

  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  private readonly codeInput = viewChild.required<ElementRef<HTMLInputElement>>('codeInput');

  constructor() {
    effect(() => {
      const asking = this.stepUp.asking();
      const dialog = this.dialog().nativeElement;
      untracked(() => {
        if (asking && !dialog.open) {
          this.code.set('');
          dialog.showModal();
          this.codeInput().nativeElement.focus();
        } else if (!asking && dialog.open) {
          dialog.close();
          this.code.set('');
        }
      });
    });
  }

  protected setCode(event: Event): void {
    this.code.set((event.target as HTMLInputElement).value.trim());
  }

  protected async submit(): Promise<void> {
    const code = this.code();
    if (!code) {
      return;
    }
    await this.stepUp.submit(code);
    // Whether it was accepted or not, the code is used up: a time-based one is
    // good for one window, and a recovery code for one use.
    this.code.set('');
  }

  protected dismiss(): void {
    this.code.set('');
    this.stepUp.dismiss();
  }

  /** Escape: the native dialog would close itself; the service decides instead. */
  protected cancel(event: Event): void {
    event.preventDefault();
    this.dismiss();
  }
}
