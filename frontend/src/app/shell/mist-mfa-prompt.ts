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
    <dialog #dialog class="dlg" aria-labelledby="mist-mfa-title" (cancel)="cancel()">
      <form (submit)="$event.preventDefault(); verify(code.value)">
        <div class="dhd">
          <div class="stack" style="--g: 4px">
          <h2 id="mist-mfa-title">Verify your Mist account</h2>
          <p class="cap">{{ mfa.prompt()?.message }}</p>
          </div>
        </div>
        <div class="dbd">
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
        <div class="dft">
            <button class="btn" type="button" (click)="cancel()">Cancel</button>
            <button class="btn primary" type="submit">Verify</button>
        </div>
      </form>
    </dialog>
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
