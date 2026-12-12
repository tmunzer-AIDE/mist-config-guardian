import {
  ChangeDetectionStrategy,
  Component,
  effect,
  ElementRef,
  inject,
  viewChild,
} from '@angular/core';
import { MistMfaService } from '../core/mist-mfa.service';

@Component({
  selector: 'app-mist-mfa-prompt',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <dialog #dialog class="dialog cap" aria-labelledby="mist-mfa-title" (cancel)="cancel()">
      <form class="contents" (submit)="$event.preventDefault(); verify(code.value)">
        <div class="dialog-head">
          <h2 class="dialog-title" id="mist-mfa-title">Verify your Mist account</h2>
          <p class="cap muted">{{ mfa.prompt()?.message }}</p>
        </div>
        <div class="dialog-body">
          <label class="field">
            Mist verification code
            <input class="input"
              #code
              id="mist-mfa-code"
              name="two_factor"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              required
              autofocus
            />
          </label>
        </div>
        <div class="dialog-foot">
          <div class="actions">
            <button class="btn" type="button" (click)="cancel()">Cancel</button>
            <button class="btn primary" type="submit">Verify</button>
          </div>
        </div>
      </form>
    </dialog>
  `,
  styles: `
    .contents {
      display: contents;
    }
  `,
})
export class MistMfaPrompt {
  protected readonly mfa = inject(MistMfaService);
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');

  constructor() {
    effect(() => {
      const prompt = this.mfa.prompt();
      const dialog = this.dialog().nativeElement;
      if (prompt) {
        dialog.querySelector('form')?.reset();
        if (!dialog.open) dialog.showModal();
      } else if (dialog.open) {
        dialog.close();
        dialog.querySelector('form')?.reset();
      }
    });
  }

  protected verify(code: string): void {
    if (code.trim()) this.mfa.prompt()?.complete(code.trim());
  }

  protected cancel(): void {
    this.mfa.prompt()?.complete(null);
  }
}
