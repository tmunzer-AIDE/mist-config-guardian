import {
  ChangeDetectionStrategy,
  Component,
  contentChild,
  DestroyRef,
  Directive,
  effect,
  inject,
  Injectable,
  input,
  signal,
  TemplateRef,
} from '@angular/core';

/**
 * What the top bar shows for the current page: the place's name, its one-line
 * qualifier and the page-wide controls (window, refresh, the primary action).
 * Instrument puts these in the top bar, so a page declares them with
 * `<app-page-head>` and the shell draws them.
 */
@Injectable({ providedIn: 'root' })
export class PageHeadService {
  readonly title = signal('');
  readonly sub = signal('');
  readonly actions = signal<TemplateRef<unknown> | null>(null);
  private owner: object | null = null;

  claim(owner: object, title: string, sub: string, actions: TemplateRef<unknown> | null): void {
    this.owner = owner;
    this.title.set(title);
    this.sub.set(sub);
    this.actions.set(actions);
  }

  release(owner: object): void {
    // A page entering may claim the header before the leaving one is destroyed.
    if (this.owner !== owner) return;
    this.owner = null;
    this.title.set('');
    this.sub.set('');
    this.actions.set(null);
  }
}

/** Marks the page-wide controls: `<ng-template pageActions>…</ng-template>`. */
@Directive({ selector: 'ng-template[pageActions]' })
export class PageActions {
  readonly template = inject(TemplateRef);
}

/**
 * Declares the page's title, qualifier and actions for the top bar. Renders
 * nothing where it stands. The title also becomes the document title.
 */
@Component({
  selector: 'app-page-head',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { hidden: '' },
  template: '',
})
export class PageHead {
  readonly title = input.required<string>();
  readonly sub = input('');
  private readonly actions = contentChild(PageActions);
  private readonly head = inject(PageHeadService);

  constructor() {
    effect(() => {
      const title = this.title();
      this.head.claim(this, title, this.sub(), this.actions()?.template ?? null);
      document.title = title ? `${title} · Config Guardian` : 'Config Guardian';
    });
    inject(DestroyRef).onDestroy(() => this.head.release(this));
  }
}
