import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';

import { ClockService } from '../core/clock.service';
import {
  Band,
  BAND_LABEL,
  COVERAGE_LABEL,
  earlyNote,
  GuardianSummary,
  guardianHeadline,
  guardianState,
  guardianTone,
  RECOVERY_LABEL,
  sourceLabel,
} from '../core/guardian.model';

/**
 * One audit's Guardian result, in one badge.
 *
 * It never colours an unknown answer as a clean one: only a published result
 * takes a severity tone, and "not recorded", "could not be read" and "still
 * investigating" each say what they are instead of falling back to none.
 *
 * An early result is labelled as early wherever it is shown, including when the
 * investigation has already finished without a final one — otherwise a partial
 * answer would read as a settled verdict.
 *
 * `summary` left unset renders nothing at all, which is how a page says it did
 * not ask; `null` renders "no investigation recorded", which is an answer.
 *
 * `scope` names what the printed bands are measured over. A page that shows the
 * badge beside rows of its own narrower scope sets it, so an audit-wide peak is
 * never read as the peak of the site or the device listed under it.
 */
@Component({
  selector: 'app-guardian-badge',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (shown()) {
      <div class="guardian" [attr.data-tone]="tone()" aria-label="Guardian investigation result">
        <strong>Guardian · {{ headline() }}</strong>
        @if (early(); as note) {
          <span class="early">{{ note }}</span>
        }
        @if (result(); as result) {
          @if (scope(); as note) {
            <span class="scope">{{ note }}</span>
          }
          <span
            >Peak: {{ band(result.peak) }} · Current: {{ band(result.current) }}
            @if (recovery()) {
              · {{ recovery() }}
            }
          </span>
          <span
            >Confidence: {{ result.confidence }} · Deterministic coverage: {{ coverage() }}</span
          >
          @if (!compact()) {
            <span>{{ result.summary }}</span>
            <span>Evidence as of {{ at(result.evaluated_at) }} · Sources: {{ sources() }}</span>
          }
        } @else {
          <span>{{ explanation() }}</span>
        }
        @if (reason(); as reason) {
          <span>{{ reason }}</span>
        }
      </div>
    }
  `,
  styles: `
    :host {
      display: block;
    }
    .guardian {
      display: grid;
      gap: 4px;
      margin: 10px 0;
      font-size: 12px;
      line-height: 1.45;
      color: var(--ink2);
      overflow-wrap: anywhere;
    }
    strong {
      font-weight: 650;
      color: var(--ink);
    }
    .early {
      font-weight: 650;
      color: var(--ink);
    }
    .scope {
      font-style: italic;
    }
    [data-tone='crit'] strong {
      color: var(--red);
    }
    [data-tone='warn'] strong {
      color: var(--amber);
    }
  `,
})
export class GuardianBadge {
  private readonly clock = inject(ClockService);
  readonly summary = input<GuardianSummary | null | undefined>(undefined);
  readonly compact = input(false);
  /** What the bands below are measured over, for a page whose surrounding rows are narrower. */
  readonly scope = input('');

  /** Unset means the page asked nothing; every other value is an answer worth printing. */
  protected readonly shown = computed(() => this.summary() !== undefined);
  protected readonly state = computed(() => guardianState(this.summary()));
  protected readonly headline = computed(() => guardianHeadline(this.state()));
  protected readonly tone = computed(() => guardianTone(this.state()));
  protected readonly result = computed(() => {
    const state = this.state();
    return state.kind === 'result' ? state.result : null;
  });
  protected readonly early = computed(() => {
    const state = this.state();
    return state.kind === 'result' ? earlyNote(state) : null;
  });
  protected readonly recovery = computed(() => {
    const result = this.result();
    return result ? RECOVERY_LABEL[result.recovery] : '';
  });
  protected readonly coverage = computed(() => {
    const result = this.result();
    return result ? COVERAGE_LABEL[result.coverage] : '';
  });
  protected readonly sources = computed(() => {
    const result = this.result();
    const sources = (result?.sources ?? []).map(sourceLabel);
    return sources.length ? sources.join(', ') : 'none recorded';
  });

  /** Why there is no result, said from the state rather than from a default. */
  protected readonly explanation = computed(() => {
    switch (this.state().kind) {
      case 'not_recorded':
        return 'No Guardian investigation was recorded for this change.';
      case 'unavailable':
        return 'The stored result could not be read. This is not a clean result: nothing is known here.';
      case 'pending':
        return 'Guardian is still collecting evidence. No result has been published yet.';
      default:
        return 'The investigation finished without publishing a result.';
    }
  });

  /** The root's own reason, shown beside whatever state it explains. */
  protected readonly reason = computed(() => {
    const state = this.state();
    return state.kind === 'not_recorded' || state.kind === 'unavailable' ? null : state.reason;
  });

  /** A band in words. Beside a worded headline the bare enum reads as its opposite: under an
   *  "impact not established" verdict, a current of `none` looks like a clean current state. */
  protected readonly band = (value: Band) => BAND_LABEL[value];
  protected readonly at = (value: string) => this.clock.when(value);
}
