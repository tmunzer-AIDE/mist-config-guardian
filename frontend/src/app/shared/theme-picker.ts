import { ChangeDetectionStrategy, Component, inject } from '@angular/core';

import { ThemePreference, ThemeService } from '../core/theme.service';

@Component({
  selector: 'app-theme-picker',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="stack" style="--g: 4px">
      <span class="cap">Appearance</span>
      <div class="seg neutral" style="align-self: flex-start" data-theme-switch role="group" aria-label="Appearance">
        @for (choice of themeChoices; track choice.value) {
          <button type="button" [attr.aria-pressed]="theme.preference() === choice.value"
            (click)="theme.set(choice.value)">{{ choice.label }}</button>
        }
      </div>
    </div>
  `,
})
export class ThemePicker {
  protected readonly theme = inject(ThemeService);
  protected readonly themeChoices: { value: ThemePreference; label: string }[] = [
    { value: 'system', label: 'System' },
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
  ];
}
