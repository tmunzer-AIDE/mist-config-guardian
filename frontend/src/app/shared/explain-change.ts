import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';

import {
  AiAssistCard,
  AiAssistService,
  AiDiffFollowup,
  AiDiffSummary,
} from '../features/history/ai-assist.service';
import { Pill } from './status';

type State =
  | { kind: 'idle' }
  | { kind: 'busy' }
  | { kind: 'done'; summary: AiDiffSummary }
  | { kind: 'error'; message: string };

const CARD_PILL: Record<AiAssistCard['level'], string> = {
  info: 'off',
  warn: 'warn',
  crit: 'bad',
};

/**
 * "Explain this change": an AI summary of one comparison, and questions about it.
 *
 * Advisory only. Nothing else on the page waits for it, a refusal (AI not set up)
 * hides the button for the session, and every text the model wrote is shown
 * through interpolation, never as markup. The summary runs by itself when an
 * administrator turned automatic summaries on.
 */
@Component({
  selector: 'app-explain-change',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Pill],
  template: `
    @if (offered()) {
      <div class="stack" style="--g: 8px">
        @switch (state().kind) {
          @case ('idle') {
            <div class="row">
              <button class="btn sm" type="button" (click)="explain(false)">
                Explain this change
              </button>
            </div>
          }
          @case ('busy') {
            <p class="cap row" role="status">
              <span class="spin" aria-hidden="true"></span>Reading the change…
            </p>
          }
          @case ('error') {
            <div class="row">
              <span class="cap" role="status">{{ errorMessage() }}</span>
              <button class="linkbtn" type="button" (click)="explain(false)">Try again</button>
            </div>
          }
          @case ('done') {
            @if (summary(); as result) {
              <section class="well stack" aria-label="AI explanation of this change">
                <p style="white-space: pre-line">{{ result.summary }}</p>
                @if (result.cards.length) {
                  <div class="stack" style="--g: 6px">
                    @for (card of result.cards; track $index) {
                      <div class="row base">
                        <app-pill
                          [label]="card.kind === 'intent' ? 'Intent' : 'Check'"
                          [kind]="pill[card.level]"
                        />
                        <span>{{ card.text }}</span>
                        @if (card.field) {
                          <code class="pill plain">{{ card.field }}</code>
                        }
                      </div>
                    }
                  </div>
                }
                @for (entry of answers(); track $index) {
                  <div class="stack" style="--g: 2px">
                    <strong class="cap">{{ entry.question }}</strong>
                    <p>{{ entry.answer }}</p>
                  </div>
                }
                <form class="toolbar" (submit)="$event.preventDefault(); ask()">
                  <input
                    class="input grow"
                    type="text"
                    aria-label="Ask about this change"
                    placeholder="Ask about this change"
                    maxlength="500"
                    [value]="question()"
                    [disabled]="asking()"
                    (input)="question.set($any($event.target).value)"
                  />
                  <button
                    class="btn sm"
                    type="submit"
                    [disabled]="asking() || question().trim().length < 3"
                  >
                    {{ asking() ? 'Asking…' : 'Ask' }}
                  </button>
                </form>
                @if (askError()) {
                  <p class="cap" role="status">{{ askError() }}</p>
                }
                <p class="cap row between">
                  <span>{{ result.disclaimer }} · {{ result.model }}</span>
                  <button class="linkbtn" type="button" (click)="explain(true)">
                    Regenerate
                  </button>
                </p>
              </section>
            }
          }
        }
      </div>
    }
  `,
})
export class ExplainChange {
  readonly organizationId = input.required<string>();
  readonly fromVersionId = input.required<string>();
  readonly toVersionId = input.required<string>();

  private readonly ai = inject(AiAssistService);

  protected readonly pill = CARD_PILL;
  protected readonly state = signal<State>({ kind: 'idle' });
  protected readonly question = signal('');
  protected readonly asking = signal(false);
  protected readonly askError = signal('');
  protected readonly answers = signal<AiDiffFollowup[]>([]);

  /** Shown unless AI is known to be off: an unknown status lets the click find out. */
  protected readonly offered = computed(() => this.ai.availability() !== 'disabled');
  protected readonly summary = computed(() => {
    const state = this.state();
    return state.kind === 'done' ? state.summary : null;
  });
  protected readonly errorMessage = computed(() => {
    const state = this.state();
    return state.kind === 'error' ? state.message : '';
  });

  /** Which comparison a reply belongs to; a reply for an earlier one is dropped. */
  private request = 0;

  constructor() {
    void this.ai.loadStatus();
    effect(() => {
      const key = [this.organizationId(), this.fromVersionId(), this.toVersionId()];
      const automatic = this.ai.automatic();
      untracked(() => {
        this.request += 1;
        this.state.set({ kind: 'idle' });
        this.answers.set([]);
        this.question.set('');
        this.askError.set('');
        if (automatic && key.every(Boolean)) void this.explain(false);
      });
    });
  }

  protected async explain(regenerate: boolean): Promise<void> {
    const request = ++this.request;
    this.state.set({ kind: 'busy' });
    const outcome = await this.ai.summarise({
      organization_id: this.organizationId(),
      from_version_id: this.fromVersionId(),
      to_version_id: this.toVersionId(),
      ...(regenerate ? { regenerate: true } : {}),
    });
    if (request !== this.request) return;
    if (outcome.status === 'ok') {
      this.state.set({ kind: 'done', summary: outcome.value });
      if (regenerate) this.answers.set([]);
    } else {
      this.state.set({ kind: 'error', message: outcome.message });
    }
  }

  protected async ask(): Promise<void> {
    const question = this.question().trim();
    if (question.length < 3 || this.asking()) return;
    const request = this.request;
    this.asking.set(true);
    this.askError.set('');
    const outcome = await this.ai.followUp({
      organization_id: this.organizationId(),
      from_version_id: this.fromVersionId(),
      to_version_id: this.toVersionId(),
      question,
    });
    this.asking.set(false);
    if (request !== this.request) return;
    if (outcome.status === 'ok') {
      this.answers.update((list) => [...list, outcome.value]);
      this.question.set('');
    } else {
      this.askError.set(outcome.message);
    }
  }
}
