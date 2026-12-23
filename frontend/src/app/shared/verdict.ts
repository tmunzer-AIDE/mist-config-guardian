import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';

import { dismissed, OutageGrade, OutageSummary } from '../core/outage.model';
import { Pill } from './status';

/** What the outage detection says about one change, worded the same on every screen. */
export interface Verdict {
  label: string;
  pill: 'bad' | 'warn' | 'good' | 'run' | 'off';
  /** A flag stands against the change and nobody dismissed it. */
  incident: boolean;
}

/** The outcome of a change nothing is flagged for. */
const QUIET: Record<OutageGrade, Verdict> = {
  likely: { label: 'Likely impact', pill: 'warn', incident: false },
  possibly: { label: 'Possible impact', pill: 'warn', incident: false },
  expected_effect: { label: 'Expected effect', pill: 'off', incident: false },
  unrelated: { label: 'Effect not related', pill: 'off', incident: false },
  no_impact: { label: 'No impact', pill: 'good', incident: false },
  not_enough_data: { label: 'Not enough data', pill: 'off', incident: false },
  not_monitored: { label: 'Not monitored', pill: 'off', incident: false },
};

type Graded = Pick<OutageSummary, 'grade' | 'flagged' | 'state' | 'status' | 'feedback'>;

/**
 * The one wording of a change's verdict: how sure the detection is, then
 * whether the effect is still there ("Likely impact · ongoing"). Red is kept
 * for an effect that is still there. A flag people dismissed is not an
 * incident, and neither is one the detection took back.
 */
export function verdictOf(outage: Graded): Verdict {
  if (outage.flagged && outage.state !== 'withdrawn') {
    if (dismissed(outage)) return { label: 'Dismissed · not related', pill: 'off', incident: false };
    const grade = outage.flagged === 'likely' ? 'Likely impact' : 'Possible impact';
    const state = outage.state ?? 'unresolved';
    return { label: `${grade} · ${state}`, pill: state === 'ongoing' ? 'bad' : 'warn', incident: true };
  }
  if (outage.state === 'withdrawn') return { label: 'Flag withdrawn', pill: 'off', incident: false };
  if (!outage.grade) {
    return outage.status === 'active'
      ? { label: 'Watching', pill: 'run', incident: false }
      : { label: 'Not evaluated', pill: 'off', incident: false };
  }
  return QUIET[outage.grade];
}

/**
 * Whether the detection has anything to say about the change. An evaluation
 * that ended with no grade (it reached no site) says nothing, and the screens
 * then word the change as if it had none.
 */
export function speaks(outage: Graded | null | undefined): outage is Graded {
  return (
    !!outage &&
    (!!outage.grade || !!outage.flagged || outage.state === 'withdrawn' || outage.status === 'active')
  );
}

/**
 * A verdict where it is shown, linking to what the detection measured when
 * `link` is given. `quiet` draws an outcome that needs nobody as plain text,
 * for long lists where a pill per row would be noise.
 */
@Component({
  selector: 'app-verdict',
  imports: [NgTemplateOutlet, RouterLink, Pill],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { style: 'display: contents' },
  template: `
    <ng-template #body>
      @if (plain()) {
        <span class="muted">{{ label() }}</span>
      } @else {
        <app-pill [label]="label()" [kind]="pill()" />
      }
    </ng-template>
    @if (link(); as to) {
      <a class="plainlink" data-verdict-link [routerLink]="to" [attr.aria-label]="label() + ': see what was measured'"
        ><ng-container [ngTemplateOutlet]="body"
      /></a>
    } @else {
      <ng-container [ngTemplateOutlet]="body" />
    }
  `,
})
export class VerdictPill {
  readonly label = input.required<string>();
  readonly pill = input<string | null>(null);
  readonly link = input<unknown[] | null>(null);
  readonly quiet = input(false);
  protected readonly plain = computed(
    () => !this.pill() || (this.quiet() && (this.pill() === 'off' || this.pill() === 'good')),
  );
}
