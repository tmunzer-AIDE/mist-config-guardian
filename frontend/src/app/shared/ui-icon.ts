import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** The line icons of the shell, drawn on the Homelab 24px grid. */
export type IconName =
  | 'overview'
  | 'changes'
  | 'incidents'
  | 'configuration'
  | 'restores'
  | 'impact'
  | 'checks'
  | 'settings'
  | 'chevron-down'
  | 'search'
  | 'bell'
  | 'close'
  | 'account'
  | 'sign-out'
  | 'health';

/**
 * A decorative line icon: `<svg uiIcon="changes"></svg>`. It is hidden from
 * assistive technology, so the control or text beside it carries the name.
 */
@Component({
  selector: 'svg[uiIcon]',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    viewBox: '0 0 24 24',
    width: '16',
    height: '16',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '2',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
    focusable: 'false',
  },
  template: `
    @switch (uiIcon()) {
      @case ('overview') {
        <svg:path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z" />
      }
      @case ('changes') {
        <svg:circle cx="12" cy="12" r="3.5" />
        <svg:path d="M3 12h5.5M15.5 12H21" />
      }
      @case ('incidents') {
        <svg:path d="M12 4 3 19h18z" />
        <svg:path d="M12 10v4M12 16.5v.5" />
      }
      @case ('configuration') {
        <svg:path d="M4 6h6l2 2h8v10H4z" />
      }
      @case ('restores') {
        <svg:path d="M4 12a8 8 0 1 0 2.6-5.9" />
        <svg:path d="M4 4v4.5h4.5" />
      }
      @case ('impact') {
        <svg:path d="M4 4v16h16" />
        <svg:path d="m7.5 15 3.5-4.5 3 2.5 5.5-6" />
      }
      @case ('checks') {
        <svg:path d="M12 3 4.5 6v5.5c0 4.4 3 7.9 7.5 9.5 4.5-1.6 7.5-5.1 7.5-9.5V6z" />
        <svg:path d="m8.5 12 2.5 2.5 4.5-5" />
      }
      @case ('settings') {
        <svg:path d="M4 7h10M18 7h2M4 17h4M12 17h8" />
        <svg:circle cx="16" cy="7" r="2" />
        <svg:circle cx="10" cy="17" r="2" />
      }
      @case ('chevron-down') {
        <svg:path d="m6 9 6 6 6-6" />
      }
      @case ('search') {
        <svg:circle cx="11" cy="11" r="6.5" />
        <svg:path d="m16 16 4 4" />
      }
      @case ('bell') {
        <svg:path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z" />
        <svg:path d="M10 20.5a2 2 0 0 0 4 0" />
      }
      @case ('close') {
        <svg:path d="m6 6 12 12M18 6 6 18" />
      }
      @case ('account') {
        <svg:circle cx="12" cy="8.5" r="3.5" />
        <svg:path d="M5 20a7 7 0 0 1 14 0" />
      }
      @case ('sign-out') {
        <svg:path d="M10 4H5v16h5" />
        <svg:path d="M14 8l4 4-4 4M18 12H9" />
      }
      @case ('health') {
        <svg:path d="M3 12h4l2-5 4 10 2-5h6" />
      }
    }
  `,
})
export class UiIcon {
  readonly uiIcon = input.required<IconName>();
}
